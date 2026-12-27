use super::*;
use crate::tcp::proxy_connector::Greeting;
impl SocksTcpClientHandler {
    pub fn new(auth_info: Option<(String, String)>) -> std::io::Result<Self> {
        match auth_info.as_ref() {
            Some((username, password)) => Self::from_credentials(Some(username), Some(password)),
            None => Self::from_credentials(None, None),
        }
    }

    pub(crate) fn from_credentials(
        username: Option<&str>,
        password: Option<&str>,
    ) -> std::io::Result<Self> {
        validate_socks_client_credentials(username, password)?;
        let auth_request = username.zip(password).map(|(username, password)| {
            let mut request = vec![VER_AUTH, username.len() as u8];
            request.extend_from_slice(username.as_bytes());
            request.push(password.len() as u8);
            request.extend_from_slice(password.as_bytes());
            request
        });

        Ok(Self {
            method: if auth_request.is_some() {
                METHOD_USERNAME
            } else {
                METHOD_NONE
            },
            auth_request,
            udp_mode: SocksUdpMode::Disabled,
        })
    }

    pub(crate) fn with_udp_mode(mut self, mode: SocksUdpMode) -> Self {
        self.udp_mode = mode;
        self
    }
}

pub(crate) fn validate_socks_client_credentials(
    username: Option<&str>,
    password: Option<&str>,
) -> std::io::Result<()> {
    match (username, password) {
        (None, None) => Ok(()),
        (Some(username), Some(password)) => {
            if [username, password]
                .iter()
                .all(|credential| (1..=usize::from(u8::MAX)).contains(&credential.len()))
            {
                return Ok(());
            }
            Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "SOCKS5 client username and password must each contain 1 to 255 bytes",
            ))
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "SOCKS5 client username and password must both be provided",
        )),
    }
}

#[async_trait]
impl Greeting for SocksTcpClientHandler {
    async fn exchange(&self, stream: &mut Box<dyn AsyncStream>) -> io::Result<()> {
        write_all(stream, &[VER_SOCKS5, 1, self.method]).await?;
        stream.flush().await?;
        let mut reply = [0; 2];
        // Bound read-ahead to this stage while retaining StreamReader's EOF semantics.
        StreamReader::new_with_buffer_size(reply.len())
            .read_slice_into(stream, &mut reply)
            .await?;
        self.validate_method(reply)
    }

    async fn finish(
        &self,
        stream: Box<dyn AsyncStream>,
        target: &ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        self.send_command(stream, CMD_CONNECT, target.location())
            .await
            .map(|(stream, _)| stream)
    }

    async fn finish_udp(
        &self,
        stream: Box<dyn AsyncStream>,
        route: &dyn crate::tcp::carrier_dialer::CarrierDialer,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        if self.udp_mode != SocksUdpMode::Associate {
            return self.finish_uot(stream, target).await;
        }
        let wildcard = NetLocation::from_ip_addr(Ipv4Addr::UNSPECIFIED.into(), 0);
        let (control, bound) = self
            .send_command(stream, CMD_UDP_ASSOCIATE, &wildcard)
            .await?;
        crate::socks5_udp_client::associate(route, control, bound, target.into_location()).await
    }
}

impl SocksTcpClientHandler {
    async fn authenticate(
        &self,
        stream: &mut Box<dyn AsyncStream>,
        stream_reader: &mut StreamReader,
    ) -> io::Result<()> {
        if let Some(auth_request) = &self.auth_request {
            let mut reply = [0; 2];
            write_all(stream, auth_request).await?;
            stream.flush().await?;
            stream_reader.read_slice_into(stream, &mut reply).await?;
            Self::validate_auth(reply)?;
        }
        Ok(())
    }
    fn validate_method(&self, reply: [u8; 2]) -> io::Result<()> {
        let [version, method] = reply;
        if version != VER_SOCKS5 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("Unsupported SOCKS version: {version}"),
            ));
        }
        if method == METHOD_INVALID {
            return Err(SocksRejection::error(
                io::ErrorKind::InvalidInput,
                "SOCKS server rejected auth method",
            ));
        }
        if method != self.method {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("SOCKS server selected auth method {method}, which was not offered"),
            ));
        }
        Ok(())
    }
    fn validate_auth(reply: [u8; 2]) -> io::Result<()> {
        let [version, result] = reply;
        if version != VER_AUTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Unsupported SOCKS auth version",
            ));
        }
        if result != RESULT_SUCCESS {
            return Err(SocksRejection::error(
                io::ErrorKind::InvalidInput,
                format!("SOCKS server authentication failed: error {result}"),
            ));
        }
        Ok(())
    }

    async fn command(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        command: u8,
        remote: &NetLocation,
    ) -> io::Result<(TcpClientSetupResult, NetLocation)> {
        self.exchange(&mut client_stream).await?;
        self.send_command(client_stream, command, remote).await
    }

    async fn send_command(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        command: u8,
        remote: &NetLocation,
    ) -> io::Result<(TcpClientSetupResult, NetLocation)> {
        let mut stream_reader = StreamReader::new_with_buffer_size(400);
        self.authenticate(&mut client_stream, &mut stream_reader)
            .await?;
        let mut connect_request = vec![VER_SOCKS5, command, 0];
        connect_request.extend(write_location_to_vec(remote)?);
        write_all(&mut client_stream, &connect_request).await?;
        client_stream.flush().await?;

        let bound = read_bound(&mut client_stream, &mut stream_reader, command).await?;
        let early_data = stream_reader.unparsed_data();
        let early_data = (!early_data.is_empty()).then(|| early_data.to_vec());
        Ok((
            TcpClientSetupResult {
                client_stream,
                early_data,
            },
            bound,
        ))
    }
}

async fn read_bound(
    client_stream: &mut Box<dyn AsyncStream>,
    stream_reader: &mut StreamReader,
    command: u8,
) -> io::Result<NetLocation> {
    let connect_response = reply_header(client_stream, stream_reader).await?;
    let bound = read_location(client_stream, stream_reader).await?;

    if connect_response != RESULT_SUCCESS {
        let operation = if command == CMD_CONNECT {
            "connect"
        } else {
            "UDP associate"
        };
        return Err(SocksRejection::from_reply(
            std::io::ErrorKind::InvalidInput,
            connect_response,
            format!("SOCKS server {operation} command failed: error {connect_response}"),
        ));
    }
    Ok(bound)
}

async fn reply_header(
    client_stream: &mut Box<dyn AsyncStream>,
    stream_reader: &mut StreamReader,
) -> io::Result<u8> {
    let socks_version = stream_reader.read_u8(client_stream).await?;
    if socks_version != VER_SOCKS5 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Unsupported SOCKS version: {socks_version}"),
        ));
    }

    let connect_response = stream_reader.read_u8(client_stream).await?;
    let reserved = stream_reader.read_u8(client_stream).await?;
    if reserved != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "SOCKS server responded with invalid reserved bit",
        ));
    }
    Ok(connect_response)
}

#[async_trait]
impl TcpClientHandler for SocksTcpClientHandler {
    fn greeting(&self) -> Option<&dyn Greeting> {
        Some(self)
    }

    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        self.command(client_stream, CMD_CONNECT, target.location())
            .await
            .map(|(stream, _)| stream)
    }

    fn supports_udp_over_tcp(&self) -> bool {
        self.udp_mode != SocksUdpMode::Disabled
    }

    async fn connect_client_udp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let mut stream = transport.open.await?;
        self.exchange(&mut stream).await?;
        self.finish_udp(stream, transport.route.as_ref(), target)
            .await
    }

    async fn setup_client_udp_bidirectional(
        &self,
        client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn crate::async_stream::AsyncMessageStream>> {
        if self.udp_mode != SocksUdpMode::UotV2 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SOCKS UoT is disabled",
            ));
        }
        let mut stream = client_stream;
        self.exchange(&mut stream).await?;
        self.finish_uot(stream, target).await
    }
}

impl SocksTcpClientHandler {
    async fn finish_uot(
        &self,
        stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        if self.udp_mode != SocksUdpMode::UotV2 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "SOCKS UoT is disabled",
            ));
        }
        let destination = write_location_to_vec(target.location())?;
        let magic = NetLocation::new(Address::Hostname(UOT_V2_MAGIC_ADDRESS.to_owned()), 0);
        let setup = self.finish(stream, &magic.into()).await?;
        connect_uot(setup, &destination).await
    }
}
async fn connect_uot(
    setup: TcpClientSetupResult,
    destination: &[u8],
) -> io::Result<Box<dyn AsyncMessageStream>> {
    let TcpClientSetupResult {
        mut client_stream,
        early_data,
    } = setup;
    write_all(&mut client_stream, &[1]).await?;
    write_all(&mut client_stream, destination).await?;
    client_stream.flush().await?;
    let mut stream = UotV2Stream::new(client_stream);
    if let Some(data) = early_data {
        stream.feed_initial_read_data(&data)?;
    }
    Ok(Box::new(stream))
}
