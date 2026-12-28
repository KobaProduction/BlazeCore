use super::*;
use crate::resources::BudgetPermit;
use crate::tcp::ingress::{IngressCapability, raw};
use TcpServerSetupResult as Setup;
use std::io;

pub(crate) struct StreamAdmission {
    _permit: BudgetPermit,
    timeout: Duration,
}
impl StreamAdmission {
    pub(crate) fn new(permit: BudgetPermit, timeout: Duration) -> Self {
        Self {
            _permit: permit,
            timeout,
        }
    }
}

async fn setup_server_stream<AS>(
    stream: AS,
    server_handler: Arc<dyn TcpServerHandler>,
) -> std::io::Result<TcpServerSetupResult>
where
    AS: AsyncStream + 'static,
{
    let server_stream = Box::new(stream);
    server_handler.setup_server_stream(server_stream).await
}

pub async fn process_stream<AS>(
    stream: AS,
    server_handler: Arc<dyn TcpServerHandler>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()>
where
    AS: AsyncStream + 'static,
{
    let permit = resources
        .try_stream()
        .ok_or_else(crate::resources::exhausted)?;
    process_stream_with_permit(
        stream,
        server_handler,
        resolver,
        StreamAdmission::new(permit, Duration::from_secs(60)),
        resources,
    )
    .await
}

pub(crate) async fn process_stream_with_permit<AS: AsyncStream + 'static>(
    stream: AS,
    server_handler: Arc<dyn TcpServerHandler>,
    resolver: Arc<dyn Resolver>,
    admission: StreamAdmission,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<()> {
    let source = stream.peer_addr();
    let setup = handshake(stream, server_handler, admission.timeout).await?;
    let (resolver, setup) = match setup {
        Setup::Internal(inner) => (inner.resolver, inner.setup),
        setup => (resolver, setup),
    };
    let relay = Relay {
        resolver,
        resources,
        source,
        setup_timeout: admission.timeout,
    };
    relay.authorized(setup).await
}

async fn handshake<AS: AsyncStream + 'static>(
    stream: AS,
    server_handler: Arc<dyn TcpServerHandler>,
    setup_timeout: Duration,
) -> io::Result<Setup> {
    let pending = setup_server_stream(stream, server_handler);
    timeout(setup_timeout, pending)
        .await
        .map_err(|elapsed| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("server setup timed out: {elapsed}"),
            )
        })?
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("failed to setup server stream: {error}"),
            )
        })
}
struct Relay<'a> {
    resolver: Arc<dyn Resolver>,
    resources: &'a Arc<ResourceScope>,
    source: Option<SocketAddr>,
    setup_timeout: Duration,
}
impl Relay<'_> {
    async fn authorized(self, setup_result: Setup) -> io::Result<()> {
        let (session, setup) = match setup_result {
            TcpServerSetupResult::Authorized(setup) => {
                let (session, setup) = *setup;
                (Some(session), setup)
            }
            setup => (None, setup),
        };
        // Keep the TCP and UDP relay state off the caller's stack during authorization.
        let relay = Box::pin(self.run(setup));
        match session {
            Some(session) => session.run(relay).await,
            None => relay.await,
        }
    }

    fn request(
        &self,
        target: crate::address::NetLocation,
        initial: Option<Box<[u8]>>,
    ) -> raw::Request {
        raw::Request {
            target,
            source: self.source,
            prefix: initial.map_or_else(Vec::new, |bytes| bytes.into_vec()),
            success: None,
            failure: None,
            need_flush: false,
            timeout: self.setup_timeout,
        }
    }
    async fn run(self, setup: Setup) -> io::Result<()> {
        let Setup::TcpForward {
            remote_location,
            stream,
            need_initial_flush,
            ingress,
            connection_success_response,
            connection_failure_response,
            initial_remote_data,
        } = setup
        else {
            return self.datagrams(setup).await;
        };
        let mut request = self.request(remote_location, initial_remote_data);
        request.success = connection_success_response;
        request.failure = connection_failure_response;
        request.need_flush = need_initial_flush;
        relay_tcp(stream, ingress, self.resolver, request).await
    }

    async fn datagrams(self, setup: Setup) -> io::Result<()> {
        let Setup::FixedUdp {
            remote_location,
            stream,
            need_initial_flush,
            ingress,
        } = setup
        else {
            return self.session(setup).await;
        };
        let mut stream = PeekMessageStream::new(stream);
        let request = fixed_udp_request(remote_location, self.source, need_initial_flush);
        let setup = ingress.setup(&mut stream, &self.resolver, request).await;
        drop(self.resolver);
        relay_fixed_udp(stream, setup, need_initial_flush).await
    }

    async fn session(self, setup: Setup) -> io::Result<()> {
        let (resolver, scope) = (self.resolver, self.resources);
        match setup {
            Setup::MultiDirectionalUdp {
                stream,
                need_initial_flush: flush,
                ingress,
            } => ingress.run(stream, resolver, flush, scope).await,
            Setup::SessionBasedUdp {
                stream,
                need_initial_flush: flush,
                ingress,
            } => ingress.run(stream, resolver, flush, scope).await,
            setup => finish_session(setup, resolver).await,
        }
    }
}
async fn finish_session(setup: Setup, resolver: Arc<dyn Resolver>) -> io::Result<()> {
    match setup {
        Setup::Session(session) => {
            drop(resolver);
            session.await;
            Ok(())
        }
        Setup::Internal(_) => Err(io::Error::other("nested internal inbound")),
        Setup::Authorized(_) => Err(io::Error::other("nested inbound authorization")),
        _ => unreachable!("non-session setup reached session dispatch"),
    }
}
async fn relay_tcp(
    server_stream: Box<dyn AsyncStream>,
    ingress: IngressCapability,
    resolver: Arc<dyn Resolver>,
    request: raw::Request,
) -> io::Result<()> {
    let service = ingress.bind(resolver.clone());
    let Some((mut server_stream, routed)) = raw::setup(&service, server_stream, request).await?
    else {
        return Ok(());
    };
    // The selected stream owns its route; release the catalog before the relay.
    drop(service);
    drop(resolver);
    let mut client_stream = routed.setup.unwrap().client_stream;
    let result = copy_bidirectional(&mut server_stream, &mut client_stream, false, false).await;
    crate::util::shutdown_stream_pair(&mut server_stream, &mut client_stream).await;
    result?;
    Ok(())
}

fn fixed_udp_request(
    destination: crate::address::NetLocation,
    source: Option<std::net::SocketAddr>,
    need_initial_flush: bool,
) -> FixedRequest {
    FixedRequest {
        destination,
        source,
        early_action: if need_initial_flush {
            EarlyAction::Flush
        } else {
            EarlyAction::None
        },
        deadlines: DeadlineProfile::WholeSetup,
    }
}

fn fixed_error(error: io::Error) -> io::Error {
    if crate::routing::ingress::is_policy_block(&error) {
        std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "Blocked bidirectional udp forward",
        )
    } else {
        error
    }
}
async fn relay_fixed_udp(
    mut stream: FixedUdpStream,
    setup: Result<FixedSetup, FixedError>,
    need_initial_flush: bool,
) -> std::io::Result<()> {
    let setup = match setup.map_err(into_io_error) {
        Ok(setup) => setup,
        Err(error) => {
            crate::util::shutdown_message_stream(&mut stream).await;
            return Err(fixed_error(error));
        }
    };
    run_udp_copy(
        stream,
        setup.outbound.stream,
        need_initial_flush && !setup.initial_flush_done,
    )
    .await
}

/// Unified function to run the appropriate UDP copy based on the setup result.
/// Copy messages bidirectionally between server and client message streams.
///
/// After the copy completes (whether successfully or with an error), both streams
/// are shut down to ensure proper cleanup and FIN frames are sent.
#[inline]
pub async fn run_udp_copy<S: AsyncMessageStream, C: AsyncMessageStream>(
    mut inbound: S,
    mut outbound: C,
    flush: bool,
) -> std::io::Result<()> {
    let server_flow = inbound.flow().cloned();
    let client_flow = outbound.flow().cloned();
    let copy_result = crate::control::tracked_stream::during_flows(
        server_flow.as_deref(),
        client_flow.as_deref(),
        copy_bidirectional_message(&mut inbound, &mut outbound, flush, false),
    )
    .await;
    let shutdown = shutdown(&mut inbound, &mut outbound);
    crate::control::tracked_stream::finish_shutdown(
        server_flow.as_deref(),
        client_flow.as_deref(),
        shutdown,
    )
    .await;
    copy_result
}
async fn shutdown<S: AsyncMessageStream, C: AsyncMessageStream>(
    server_stream: &mut S,
    client_stream: &mut C,
) {
    futures::join!(
        crate::util::shutdown_message_stream(server_stream),
        crate::util::shutdown_message_stream(client_stream),
    );
}
