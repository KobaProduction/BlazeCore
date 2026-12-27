use super::*;
pub(super) struct VisionSetup<'a> {
    pub(super) udp_enabled: bool,
    pub(super) routes: VlessRoutes,
    pub(super) fallback: Option<VlessFallback<'a>>,
    pub(super) legacy_xudp_resolver: Option<Arc<dyn Resolver>>,
    pub(super) policy: VisionWriteErrorPolicy,
}
impl VisionSetup<'_> {
    pub(super) async fn accept<S: VisionTransport + 'static>(
        self,
        mut tls_stream: S,
        users: &VlessUsers,
    ) -> std::io::Result<TcpServerSetupResult> {
        tls_stream.require_record_framing()?;
        let mut stream_reader = StreamReader::new_with_buffer_size(800);
        match users
            .header(&mut tls_stream, &mut stream_reader, "VLESS/Vision")
            .await?
        {
            Ok((session, user_uuid)) => {
                authenticated_setup(session, self.request(tls_stream, stream_reader, user_uuid))
                    .await
            }
            Err(error) => {
                if let Some(ref fb) = self.fallback {
                    tls_stream.allow_streaming_reads();
                    return vless_fallback_to_dest(tls_stream, stream_reader, fb).await;
                }
                Err(error)
            }
        }
    }
    async fn request<S: VisionTransport + 'static>(
        self,
        mut tls_stream: S,
        mut stream_reader: StreamReader,
        user_uuid: [u8; 16],
    ) -> std::io::Result<TcpServerSetupResult> {
        let addon_length = stream_reader.read_u8(&mut tls_stream).await?;
        let flow = if addon_length > 0 {
            parse_addons_from_reader(&mut stream_reader, &mut tls_stream, addon_length).await?
        } else {
            String::new()
        };

        let instruction = stream_reader.read_u8(&mut tls_stream).await?;
        self.command(user_uuid, flow)
            .dispatch(instruction, tls_stream, stream_reader)
            .await
    }
    fn command(self, user_uuid: [u8; 16], flow: String) -> VisionCommand {
        let Self {
            udp_enabled,
            routes,
            legacy_xudp_resolver,
            policy,
            ..
        } = self;
        let native_encryption = policy == VisionWriteErrorPolicy::AcknowledgeAccepted;
        VisionCommand {
            user_uuid,
            udp_enabled,
            proxy_selector: routes.selector,
            fixed_udp: routes.fixed_udp,
            session_udp: routes.session_udp,
            legacy_xudp_resolver,
            flow,
            policy,
            native_encryption,
        }
    }
}
struct VisionCommand {
    user_uuid: [u8; 16],
    udp_enabled: bool,
    proxy_selector: Arc<ClientProxySelector>,
    fixed_udp: FixedUdpIngress,
    session_udp: SessionUdpIngress,
    legacy_xudp_resolver: Option<Arc<dyn Resolver>>,
    flow: String,
    policy: VisionWriteErrorPolicy,
    native_encryption: bool,
}
impl VisionCommand {
    async fn dispatch<S: VisionTransport + 'static>(
        self,
        instruction: u8,
        tls_stream: S,
        stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        match instruction {
            COMMAND_TCP => self.tcp(tls_stream, stream_reader).await,
            COMMAND_UDP => self.udp(tls_stream, stream_reader).await,
            COMMAND_MUX => self.mux(tls_stream, stream_reader).await,
            unknown_protocol_type => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Unknown requested protocol: {unknown_protocol_type}"),
            )),
        }
    }
    async fn tcp<S: VisionTransport + 'static>(
        self,
        mut tls_stream: S,
        mut stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        if self.flow != XTLS_VISION_FLOW {
            return Err(std::io::Error::other("expected vision flow for TCP"));
        }

        debug!("Parsing remote location...");
        let remote_location =
            parse_remote_location_from_reader(&mut stream_reader, &mut tls_stream).await?;
        self.forward(tls_stream, remote_location, stream_reader.unparsed_data())
    }
    fn forward<S: VisionTransport + 'static>(
        self,
        tls_stream: S,
        remote_location: NetLocation,
        unparsed_data: &[u8],
    ) -> std::io::Result<TcpServerSetupResult> {
        self.check_tcp(&remote_location)?;
        debug!("Remote location parsed: {}", remote_location);
        debug!(
            "Creating VISION stream (Custom TLS) for flow: {}",
            self.flow
        );
        let vision_stream = VisionStream::new_server(tls_stream, self.user_uuid, unparsed_data)?
            .with_write_error_policy(self.policy);

        Ok(TcpServerSetupResult::TcpForward {
            connection_failure_response: None,
            remote_location,
            stream: Box::new(vision_stream),
            need_initial_flush: false,
            connection_success_response: None, // VisionStream will send VLESS response with first write
            initial_remote_data: None,         // Data fed to VisionStream instead
            ingress: (self.proxy_selector.clone()).into(),
        })
    }
    fn check_tcp(&self, remote_location: &NetLocation) -> std::io::Result<()> {
        if self.native_encryption
            && matches!(remote_location.address(), Address::Hostname(host) if host == MUX_DESTINATION_HOST)
            && remote_location.port() == MUX_DESTINATION_PORT
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Native VLESS Vision does not support H2MUX",
            ));
        }
        Ok(())
    }
    fn check_udp(&self) -> std::io::Result<()> {
        if self.native_encryption && !self.flow.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "VLESS command-2 UDP requires an empty flow with native encryption",
            ));
        }
        require_udp(self.udp_enabled, "UDP not enabled")
    }
    async fn udp<S: VisionTransport + 'static>(
        self,
        mut tls_stream: S,
        mut stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        self.check_udp()?;
        debug!("Parsing remote location...");
        let remote_location =
            parse_remote_location_from_reader(&mut stream_reader, &mut tls_stream).await?;
        debug!("Remote location parsed: {}", remote_location);
        let unparsed_data = stream_reader.unparsed_data();

        tls_stream.allow_streaming_reads();
        write_all(&mut tls_stream, SERVER_RESPONSE_HEADER).await?;
        let mut vless_stream = VlessMessageStream::new(tls_stream);
        if !unparsed_data.is_empty() {
            vless_stream.feed_initial_read_data(unparsed_data)?;
        }

        Ok(TcpServerSetupResult::FixedUdp {
            remote_location,
            stream: Box::new(vless_stream),
            need_initial_flush: self.native_encryption,
            ingress: self.fixed_udp,
        })
    }
    async fn mux<S: VisionTransport + 'static>(
        self,
        tls_stream: S,
        stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        require_udp(self.udp_enabled, "MUX/XUDP requires UDP to be enabled")?;
        // MUX/XUDP: Destination is NOT in the VLESS header - it comes in XUDP frames
        debug!("MUX/XUDP: No destination in VLESS header (destinations come in XUDP frames)");
        let unparsed_data = stream_reader.unparsed_data();

        if self.flow == XTLS_VISION_FLOW {
            self.vision_mux(tls_stream, unparsed_data)
        } else {
            self.plain_mux(tls_stream, unparsed_data).await
        }
    }
    fn vision_mux<S: VisionTransport + 'static>(
        self,
        tls_stream: S,
        unparsed_data: &[u8],
    ) -> std::io::Result<TcpServerSetupResult> {
        debug!("Creating VISION+XUDP stream (Custom TLS) with session-based UDP sockets");

        // Create VISION stream (will send VLESS response automatically on first write)
        let vision_stream =
            VisionStream::new_xudp_server(tls_stream, self.user_uuid, unparsed_data)?
                .with_write_error_policy(self.policy);

        // Wrap VISION stream in XUDP stream
        let xudp_stream = XudpMessageStream::new(Box::new(vision_stream))
            .with_legacy_resolution(self.legacy_xudp_resolver.clone());

        Ok(TcpServerSetupResult::SessionBasedUdp {
            stream: Box::new(xudp_stream),
            need_initial_flush: false, // VisionStream sends VLESS response on first write
            ingress: self.session_udp,
        })
    }
    async fn plain_mux<S: VisionTransport + 'static>(
        self,
        mut tls_stream: S,
        unparsed_data: &[u8],
    ) -> std::io::Result<TcpServerSetupResult> {
        debug!("Creating XUDP stream (Custom TLS, no VISION) with session-based UDP sockets");

        tls_stream.allow_streaming_reads();
        // Send VLESS response header immediately
        write_all(&mut tls_stream, SERVER_RESPONSE_HEADER).await?;

        // Wrap TLS stream in XUDP stream
        let mut xudp_stream = XudpMessageStream::new(Box::new(tls_stream))
            .with_legacy_resolution(self.legacy_xudp_resolver.clone());

        // Feed any unparsed data to XUDP stream
        if !unparsed_data.is_empty() {
            xudp_stream.feed_initial_read_data(unparsed_data)?;
        }

        Ok(TcpServerSetupResult::SessionBasedUdp {
            stream: Box::new(xudp_stream),
            need_initial_flush: self.native_encryption,
            ingress: self.session_udp,
        })
    }
}
