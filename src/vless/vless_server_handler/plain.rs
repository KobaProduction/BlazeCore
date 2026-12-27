use super::*;
impl VlessTcpServerHandler {
    pub(super) async fn accept_plain(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        let mut stream_reader = StreamReader::new_with_buffer_size(800);
        match self
            .users
            .header(&mut server_stream, &mut stream_reader, "VLESS")
            .await?
        {
            Ok((session, _)) => {
                authenticated_setup(session, self.plain_request(server_stream, stream_reader)).await
            }
            Err(error) => self.fallback(server_stream, stream_reader, error).await,
        }
    }
    async fn fallback(
        &self,
        server_stream: Box<dyn AsyncStream>,
        stream_reader: StreamReader,
        error: std::io::Error,
    ) -> std::io::Result<TcpServerSetupResult> {
        if let Some(ref fallback) = self.fallback {
            return vless_fallback_to_dest(
                server_stream,
                stream_reader,
                &VlessFallback {
                    address: fallback,
                    resolver: &self.resolver,
                    egress: &self.egress,
                },
            )
            .await;
        }
        Err(error)
    }
    async fn plain_request(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
        mut stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        let addon_length = stream_reader.read_u8(&mut server_stream).await?;
        if addon_length > 0 {
            let message = if self.encryption.is_some() {
                "VLESS addons not supported in current configuration, set vision: true on this VLESS server for VISION support"
            } else {
                "VLESS addons not supported in current configuration, use TLS protocol config for VISION support"
            };
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                message,
            ));
        }

        let instruction = stream_reader.read_u8(&mut server_stream).await?;

        self.dispatch_plain(instruction, server_stream, stream_reader)
            .await
    }
    async fn dispatch_plain(
        &self,
        instruction: u8,
        server_stream: Box<dyn AsyncStream>,
        stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        match instruction {
            COMMAND_TCP => self.plain_tcp(server_stream, stream_reader).await,
            COMMAND_UDP => self.plain_udp(server_stream, stream_reader).await,
            COMMAND_MUX => self.plain_mux(server_stream, stream_reader).await,
            unknown_protocol_type => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Unknown requested protocol: {unknown_protocol_type}"),
            )),
        }
    }
    async fn plain_tcp(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
        mut stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        let remote_location =
            parse_remote_location_from_reader(&mut stream_reader, &mut server_stream).await?;

        // Check for h2mux magic destination
        if let Address::Hostname(host) = remote_location.address()
            && host == MUX_DESTINATION_HOST
            && remote_location.port() == MUX_DESTINATION_PORT
        {
            return self.h2mux(server_stream, stream_reader).await;
        }
        self.forward(
            remote_location,
            server_stream,
            stream_reader.unparsed_data(),
        )
    }
    fn forward(
        &self,
        remote_location: NetLocation,
        server_stream: Box<dyn AsyncStream>,
        unparsed_data: &[u8],
    ) -> std::io::Result<TcpServerSetupResult> {
        Ok(TcpServerSetupResult::TcpForward {
            connection_failure_response: None,
            remote_location,
            stream: server_stream,
            need_initial_flush: self.encryption.is_some(),
            connection_success_response: Some(SERVER_RESPONSE_HEADER.to_vec().into_boxed_slice()),
            initial_remote_data: if unparsed_data.is_empty() {
                None
            } else {
                Some(unparsed_data.to_vec().into_boxed_slice())
            },
            ingress: (self.proxy_selector.clone()).into(),
        })
    }
    async fn h2mux(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
        stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        // Send VLESS success response before spawning h2mux session
        write_all(&mut server_stream, SERVER_RESPONSE_HEADER).await?;
        server_stream.flush().await?;
        let initial_data = stream_reader.unparsed_data_owned();
        let stream = crate::prepend_stream::PrependStream::new(server_stream, initial_data);
        Ok(self.session(stream))
    }
    fn session(
        &self,
        stream: crate::prepend_stream::PrependStream<Box<dyn AsyncStream>>,
    ) -> TcpServerSetupResult {
        let proxy_selector = self.proxy_selector.clone();
        let resolver = self.resolver.clone();
        let udp_enabled = self.udp_enabled;
        let resources = self.resources.clone();
        TcpServerSetupResult::Session(Box::pin(async move {
            if let Err(e) =
                handle_h2mux_session(stream, udp_enabled, proxy_selector, resolver, &resources)
                    .await
            {
                debug!("H2MUX session ended: {}", e);
            }
        }))
    }
    async fn plain_udp(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
        mut stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        require_udp(self.udp_enabled, "UDP not enabled")?;

        let remote_location =
            parse_remote_location_from_reader(&mut stream_reader, &mut server_stream).await?;
        let unparsed_data = stream_reader.unparsed_data();

        write_all(&mut server_stream, SERVER_RESPONSE_HEADER).await?;
        let mut vless_stream = VlessMessageStream::new(server_stream);
        if !unparsed_data.is_empty() {
            vless_stream.feed_initial_read_data(unparsed_data)?;
        }

        Ok(TcpServerSetupResult::FixedUdp {
            remote_location,
            stream: Box::new(vless_stream),
            need_initial_flush: self.encryption.is_some(),
            ingress: self.fixed_udp.clone(),
        })
    }
    async fn plain_mux(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
        stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        require_udp(self.udp_enabled, "MUX/XUDP requires UDP to be enabled")?;

        // MUX/XUDP: Destination comes in XUDP frames, not VLESS header
        let unparsed_data = stream_reader.unparsed_data();
        write_all(&mut server_stream, SERVER_RESPONSE_HEADER).await?;
        let mut xudp_stream = XudpMessageStream::new(server_stream)
            .with_legacy_resolution(self.legacy_xudp_resolver.clone());
        if !unparsed_data.is_empty() {
            xudp_stream.feed_initial_read_data(unparsed_data)?;
        }

        Ok(TcpServerSetupResult::SessionBasedUdp {
            stream: Box::new(xudp_stream),
            need_initial_flush: self.encryption.is_some(),
            ingress: self.session_udp.clone(),
        })
    }
}
