use super::*;
use crate::async_stream::AsyncMessageStream;
use std::future::Future;
use std::pin::Pin;

impl AnyTlsSession {
    /// Handle a new stream by reading destination and routing appropriately
    pub(super) async fn handle_new_stream(&self, mut stream: AnyTlsStream) -> io::Result<()> {
        let stream_id = stream.id();

        // Read destination address (SOCKS5 address format)
        let destination = setup_timeout(read_location_direct(&mut stream)).await?;
        log::debug!(
            "AnyTLS stream {stream_id} (user: {}) -> {destination}",
            self.user_name
        );
        // Check for UoT magic addresses
        if let Address::Hostname(host) = destination.address() {
            if host == UOT_V2_MAGIC_ADDRESS {
                return self.handle_uot_v2(stream).await;
            } else if host == UOT_V1_MAGIC_ADDRESS {
                return self.handle_uot_v1(stream).await;
            }
        }

        // Regular TCP forwarding with proper routing
        self.handle_tcp_forward(stream, destination).await
    }

    /// Handle regular TCP forwarding with ClientProxySelector routing
    pub(super) async fn handle_tcp_forward(
        &self,
        stream: AnyTlsStream,
        destination: NetLocation,
    ) -> io::Result<()> {
        let stream_id = stream.id();
        let service = self.tcp_ingress.clone().bind(self.resolver.clone());
        let (mut stream, setup) = ingress::setup(self, stream, destination, &service).await?;
        drop(service);
        let mut client_stream = setup.client_stream;
        let flow = client_stream.flow().cloned();
        log::debug!("AnyTLS stream {} connected to destination", stream_id);
        let result = copy_bidirectional(&mut stream, &mut *client_stream, false, false).await;
        shutdown_tcp(&mut stream, client_stream, flow.as_deref()).await;
        if let Err(error) = &result {
            log::debug!("AnyTLS stream {} ended: {}", stream_id, error);
        } else {
            log::debug!("AnyTLS stream {} completed", stream_id);
        }
        result
    }

    /// Handle UoT V2 stream (sp.v2.udp-over-tcp.arpa)
    async fn handle_uot_v2(&self, mut stream: AnyTlsStream) -> io::Result<()> {
        let stream_id = stream.id();
        self.check_udp(stream_id, "V2")?;
        let (is_connect, destination) = setup_timeout(read_request(&mut stream)).await?;
        log::debug!(
            "AnyTLS stream {} UoT V2 (user: {}, connect={}) -> {}",
            stream_id,
            self.user_name,
            is_connect,
            destination
        );

        if is_connect == 1 {
            // V2 Connect Mode: Single destination, length-prefixed packets
            self.handle_uot_v2_connect(stream, destination).await
        } else {
            // V2 Non-Connect: Same as V1 (multi-destination)
            self.handle_uot_multi_destination(stream).await
        }
    }

    /// Handle UoT V1 stream (sp.udp-over-tcp.arpa) - multi-destination mode
    async fn handle_uot_v1(&self, stream: AnyTlsStream) -> io::Result<()> {
        let stream_id = stream.id();
        self.check_udp(stream_id, "V1")?;
        log::debug!(
            "AnyTLS stream {} UoT V1 (user: {})",
            stream_id,
            self.user_name
        );

        self.handle_uot_multi_destination(stream).await
    }

    fn check_udp(&self, stream_id: u32, version: &str) -> io::Result<()> {
        if !self.udp_enabled {
            log::debug!(
                "AnyTLS stream {} UoT {} rejected: UDP not enabled",
                stream_id,
                version
            );
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "UDP not enabled for AnyTLS",
            ));
        }
        Ok(())
    }
    /// Handle UoT V2 Connect Mode (single destination)
    pub(super) async fn handle_uot_v2_connect(
        &self,
        mut stream: AnyTlsStream,
        destination: NetLocation,
    ) -> io::Result<()> {
        let stream_id = stream.id();

        let mut inbound = fixed::DeferredVless::new(&mut stream, AnyTlsDatagramAck(self));
        let setup = match self.setup_fixed_uot(&mut inbound, destination).await {
            Ok(setup) => setup,
            Err(failure) => {
                drop(inbound);
                return Err(self.fail_fixed_uot(&mut stream, failure).await);
            }
        };
        let ack = self.acknowledge(stream_id, !setup.reply.may_fail());
        tokio::pin!(ack);
        let end = relay_fixed(inbound.into_framed(), setup, ack.as_mut()).await?;
        end.finish(&mut stream, ack).await
    }
    async fn acknowledge(&self, stream_id: u32, optimistic: bool) -> io::Result<()> {
        if !optimistic {
            self.send_synack(stream_id, None).await
        } else {
            Ok(())
        }
    }
    async fn setup_fixed_uot(
        &self,
        inbound: &mut FixedUotSetup<'_, '_>,
        destination: NetLocation,
    ) -> Result<fixed::FixedSetup, fixed::FixedError> {
        use fixed::{DeadlineProfile, EarlyAction, FixedRequest, SetupTimeout};

        fixed::setup_fixed(
            inbound,
            &self.proxy_provider,
            &self.resolver,
            SetupTimeout::new(STREAM_SETUP_TIMEOUT, "AnyTLS stream setup timed out"),
            FixedRequest {
                destination,
                source: self.peer,
                early_action: EarlyAction::Acknowledge,
                deadlines: DeadlineProfile::RouteAndAcquire,
            },
        )
        .await
    }

    async fn fail_fixed_uot(
        &self,
        stream: &mut AnyTlsStream,
        failure: fixed::FixedError,
    ) -> io::Error {
        use blazecore_application::datagram_setup::Stage;

        if failure.stage == Stage::EarlyAction {
            return fixed::into_io_error(failure);
        }
        let optimistic = !failure.reply.may_fail();
        let failure = UotSetupFailure {
            blocked: fixed::route_permission_denial(&failure),
            error: fixed::into_io_error(failure),
        };
        let (error, message) = failure.response();
        self.fail_udp(stream, optimistic, &message).await;
        error
    }

    async fn fail_udp(&self, stream: &mut AnyTlsStream, optimistic: bool, message: &str) {
        if !optimistic {
            let _ = self.send_synack(stream.id(), Some(message)).await;
            return;
        }
        stream.close_read();
        if !matches!(
            tokio::time::timeout(CONTROL_FRAME_TIMEOUT, stream.shutdown()).await,
            Ok(Ok(()))
        ) {
            // Drop cannot reliably queue FIN on a saturated server channel.
            self.close_state();
        }
    }

    /// Handle UoT multi-destination mode (V1 and V2 non-connect)
    ///
    /// Uses connect_udp for proper proxy chaining support.
    async fn handle_uot_multi_destination(&self, stream: AnyTlsStream) -> io::Result<()> {
        let stream_id = stream.id();

        log::debug!("AnyTLS stream {stream_id} UoT multi-dest: starting per-destination routing");

        // Wrap AnyTlsStream as AsyncTargetedMessageStream (UotV1ServerStream)
        let server_stream: Box<dyn AsyncTargetedMessageStream> =
            Box::new(UotV1ServerStream::new_uot(stream));

        // Send successful SYNACK (protocol v2)
        let _ = self.send_synack(stream_id, None).await;

        let result = self.route_datagrams(server_stream).await;
        if let Err(e) = &result {
            log::debug!("AnyTLS stream {} UoT multi-dest ended: {}", stream_id, e);
        } else {
            log::debug!("AnyTLS stream {} UoT multi-dest completed", stream_id);
        }

        result
    }

    async fn route_datagrams(
        &self,
        server_stream: Box<dyn AsyncTargetedMessageStream>,
    ) -> io::Result<()> {
        run_udp_routing(
            ServerStream::Targeted(server_stream),
            self.proxy_provider.clone(),
            self.resolver.clone(),
            false, // no initial flush needed
            &self.resources,
        )
        .await
    }
}

async fn read_request(stream: &mut AnyTlsStream) -> io::Result<(u8, NetLocation)> {
    Ok((stream.read_u8().await?, read_location_direct(stream).await?))
}
async fn shutdown_tcp(
    stream: &mut AnyTlsStream,
    mut client_stream: Box<dyn crate::async_stream::AsyncStream>,
    flow: Option<&crate::control::flows::FlowEntry>,
) {
    let cancelled = tokio::select! {
        biased;
        _ = crate::control::tracked_stream::wait_cancel(flow) => true,
        _ = tokio::time::timeout(CONTROL_FRAME_TIMEOUT, async {
            let _ = stream.shutdown().await;
            let _ = client_stream.shutdown().await;
        }) => false,
    };
    if cancelled {
        drop(client_stream);
        stream.close_read();
        cancelled_fin(stream).await;
    }
}
enum RelayEnd {
    AckCancelled,
    Cancelled(io::Result<()>),
    Done(io::Result<()>),
}
impl RelayEnd {
    async fn finish<F: Future<Output = io::Result<()>>>(
        self,
        stream: &mut AnyTlsStream,
        ack: F,
    ) -> io::Result<()> {
        let result = match self {
            Self::Done(result) => return result,
            Self::AckCancelled => {
                stream.close_read();
                // Finish a partially written shared frame before FIN.
                let _ = ack.await;
                Err(crate::control::tracked_stream::cancelled())
            }
            Self::Cancelled(result) => {
                stream.close_read();
                result
            }
        };
        cancelled_fin(stream).await;
        result
    }
}
async fn relay_fixed<S: AsyncMessageStream, F: Future<Output = io::Result<()>>>(
    server: S,
    setup: fixed::FixedSetup,
    ack: Pin<&mut F>,
) -> io::Result<RelayEnd> {
    let client = setup.outbound.stream;
    let flow = client.flow().cloned();
    tokio::select! {
    result=ack=>result?,
    _=crate::control::tracked_stream::wait_cancel(flow.as_deref())=>{
    drop(client);
    drop(server);
    return Ok(RelayEnd::AckCancelled);
    }
    }
    Ok(transfer(server, client, flow.as_deref()).await)
}
async fn transfer(
    mut server_stream: impl AsyncMessageStream,
    mut client_stream: Box<dyn AsyncMessageStream>,
    flow: Option<&crate::control::flows::FlowEntry>,
) -> RelayEnd {
    let result = crate::control::tracked_stream::during_flow(
        flow,
        copy_bidirectional_message(&mut server_stream, &mut client_stream, false, false),
    )
    .await;
    let cancelled = shutdown_uot_relay(&mut server_stream, &mut client_stream, flow).await;
    drop(server_stream);
    if cancelled {
        drop(client_stream);
        RelayEnd::Cancelled(result)
    } else {
        RelayEnd::Done(result)
    }
}
