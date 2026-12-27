use super::*;
type Setup = std::io::Result<TcpServerSetupResult>;
impl ShadowsocksTcpHandler {
    pub(super) async fn request(&self, mut server_stream: ShadowsocksStream) -> Setup {
        let mut stream_reader = StreamReader::new_with_buffer_size(1024);

        // Blocks waiting for the location since the client always sends it before expecting a response.
        let remote_location = read_location(&mut server_stream, &mut stream_reader).await?;
        if self.aead2022 {
            padding(&mut stream_reader, &mut server_stream).await?;
        }
        // Checks for h2mux magic destination
        if let Address::Hostname(host) = remote_location.address()
            && host == MUX_DESTINATION_HOST
            && remote_location.port() == MUX_DESTINATION_PORT
        {
            return Ok(self.mux(server_stream, stream_reader));
        }
        if let Address::Hostname(host) = remote_location.address()
            && (host == UOT_V1_MAGIC_ADDRESS || host == UOT_V2_MAGIC_ADDRESS)
        {
            return self.udp(server_stream, stream_reader, host).await;
        }
        Ok(self.forward(server_stream, stream_reader, remote_location))
    }
    fn selector(&self) -> Arc<ClientProxySelector> {
        self.proxy_selector
            .clone()
            .expect("proxy_selector required for server handler")
    }
    fn mux(
        &self,
        server_stream: ShadowsocksStream,
        stream_reader: StreamReader,
    ) -> TcpServerSetupResult {
        let proxy_selector = self.selector();
        let resolver = self.resolver.clone().expect("resolver required for h2mux");
        let udp_enabled = self.udp_enabled;
        let resources = self
            .resources
            .clone()
            .expect("resources required for server handler");
        let initial_data = stream_reader.unparsed_data_owned();
        let input = crate::prepend_stream::PrependStream::new(server_stream, initial_data);
        TcpServerSetupResult::Session(Box::pin(async move {
            if let Err(e) =
                handle_h2mux_session(input, udp_enabled, proxy_selector, resolver, &resources).await
            {
                debug!("Shadowsocks h2mux session ended: {}", e);
            }
        }))
    }
    async fn udp(
        &self,
        mut server_stream: ShadowsocksStream,
        mut stream_reader: StreamReader,
        host: &str,
    ) -> Setup {
        if !self.udp_enabled {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "UDP-over-TCP is disabled for this Shadowsocks server",
            ));
        }
        if host == UOT_V1_MAGIC_ADDRESS {
            return Ok(self.multiple(server_stream, stream_reader, "V1"));
        }
        let is_connect = stream_reader.read_u8(&mut server_stream).await?;
        log::debug!("Shadowsocks UoT V2: is_connect = {}", is_connect);

        // Reads destination address using SOCKS address format
        let destination = read_location(&mut server_stream, &mut stream_reader).await?;
        log::debug!("Shadowsocks UoT V2: destination = {:?}", destination);
        if is_connect == 1 {
            return self.fixed(server_stream, stream_reader, destination);
        }
        Ok(self.multiple(server_stream, stream_reader, "V2 non-connect"))
    }
    fn multiple(
        &self,
        server_stream: ShadowsocksStream,
        stream_reader: StreamReader,
        version: &str,
    ) -> TcpServerSetupResult {
        let mut uot_stream = UotV1ServerStream::new_uot(server_stream);

        // Feeds unparsed data since first UoT packet might be in same TCP segment
        let unparsed_data = stream_reader.unparsed_data();
        if !unparsed_data.is_empty() {
            log::debug!(
                "Shadowsocks UoT {version}: feeding {} bytes of initial data",
                unparsed_data.len()
            );
            uot_stream.feed_initial_data(unparsed_data);
        }
        TcpServerSetupResult::MultiDirectionalUdp {
            stream: Box::new(uot_stream),
            need_initial_flush: false,
            ingress: self
                .targeted_udp
                .clone()
                .expect("targeted UDP ingress required for server handler"),
        }
    }
    fn fixed(
        &self,
        server_stream: ShadowsocksStream,
        stream_reader: StreamReader,
        destination: NetLocation,
    ) -> Setup {
        // V2 Connect mode: Single destination, length-prefixed packets only
        // Reuse UotV2Stream which has identical format: length(u16be) + data
        let unparsed_data = stream_reader.unparsed_data();
        let mut uot_v2_stream = UotV2Stream::new(server_stream);
        if !unparsed_data.is_empty() {
            uot_v2_stream.feed_initial_read_data(unparsed_data)?;
        }

        Ok(TcpServerSetupResult::FixedUdp {
            remote_location: destination,
            stream: Box::new(uot_v2_stream),
            need_initial_flush: false,
            ingress: self
                .fixed_udp
                .clone()
                .expect("fixed UDP ingress required for server handler"),
        })
    }
    fn forward(
        &self,
        server_stream: ShadowsocksStream,
        stream_reader: StreamReader,
        remote_location: NetLocation,
    ) -> TcpServerSetupResult {
        TcpServerSetupResult::TcpForward {
            remote_location,
            stream: Box::new(server_stream),
            // Lets the IV be written when data actually arrives rather than flushing here.
            need_initial_flush: false,
            connection_success_response: None,
            connection_failure_response: None,
            initial_remote_data: stream_reader.unparsed_data_owned(),
            ingress: self.selector().into(),
        }
    }
}
async fn padding(
    stream_reader: &mut StreamReader,
    server_stream: &mut ShadowsocksStream,
) -> std::io::Result<()> {
    let padding_len = stream_reader.read_u16_be(server_stream).await?;

    if padding_len > 0 {
        if padding_len > 900 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid padding length: {padding_len}"),
            ));
        }
        stream_reader
            .read_slice(server_stream, padding_len as usize)
            .await?;
    }
    Ok(())
}
