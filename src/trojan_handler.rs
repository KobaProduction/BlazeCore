use std::sync::Arc;

use async_trait::async_trait;
use aws_lc_rs::digest::SHA224;
use log::debug;
use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;

use crate::address::{Address, ResolvedLocation};
use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::config::ShadowsocksConfig;
use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT, handle_h2mux_session};
use crate::inbound_access::{AccessSession, InboundAccess, authenticated_setup, trojan_key};
use crate::resolver::Resolver;
use crate::shadowsocks::{
    DefaultKey, ShadowsocksCipher, ShadowsocksKey, ShadowsocksStream, ShadowsocksStreamType,
};
use crate::socks_handler::{CMD_CONNECT, CMD_UDP_ASSOCIATE, read_location, write_location_to_vec};
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{
    TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};
use crate::util::write_all;

#[cfg(test)]
mod client_handshake_tests {
    use super::*;
    use std::{
        io,
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

    #[derive(Debug, Default)]
    struct RecordingStream(Arc<parking_lot::Mutex<Vec<Vec<u8>>>>);

    impl AsyncRead for RecordingStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for RecordingStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.lock().push(bytes.to_vec());
            Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl crate::async_stream::AsyncPing for RecordingStream {
        fn supports_ping(&self) -> bool {
            false
        }
        fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
            Poll::Ready(Ok(false))
        }
    }
    impl AsyncStream for RecordingStream {}

    #[tokio::test]
    async fn client_submits_complete_handshake_in_one_write() {
        for address in ["example.com:443", "127.0.0.1:80", "[::1]:8080"] {
            let handler = TrojanTcpHandler::new_client("password", &None);
            let location = crate::address::NetLocation::from_str(address, None).unwrap();
            let stream = RecordingStream::default();
            let writes = stream.0.clone();
            handler
                .setup_client_tcp_stream(Box::new(stream), (&location).into())
                .await
                .unwrap();
            let expected = [
                create_password_hash("password").as_ref(),
                &CRLF_BYTES,
                &[CMD_CONNECT],
                &write_location_to_vec(&location).unwrap(),
                &CRLF_BYTES,
            ]
            .concat();
            assert_eq!(*writes.lock(), vec![expected]);
        }
    }
}

#[derive(Debug)]
struct ShadowsocksData {
    cipher: ShadowsocksCipher,
    key: Arc<Box<dyn ShadowsocksKey>>,
}

#[derive(Debug)]
pub struct TrojanTcpHandler {
    resources: Option<Arc<crate::resources::ResourceScope>>,
    authentication: Authentication,
    shadowsocks_data: Option<ShadowsocksData>,
    /// Proxy selector for server handler use. None when used as client handler.
    proxy_selector: Option<Arc<ClientProxySelector>>,
    /// DNS resolver for h2mux sessions. None when used as client handler.
    resolver: Option<Arc<dyn Resolver>>,
}

enum Authentication {
    Static(Box<[u8]>),
    Managed(Arc<InboundAccess>),
}

impl std::fmt::Debug for Authentication {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Authentication([redacted])")
    }
}

impl Authentication {
    fn authenticate(&self, received: &[u8]) -> std::io::Result<Option<AccessSession>> {
        if received.len() != 56 {
            return Err(std::io::Error::other(format!(
                "Invalid password hash length, expected 56, got {}",
                received.len(),
            )));
        }
        match self {
            Self::Static(hash) if hash.ct_eq(received).unwrap_u8() == 1 => Ok(None),
            Self::Static(_) => Err(std::io::Error::other("invalid Trojan password hash")),
            Self::Managed(access) => access
                .login(trojan_key(received))
                .map(Some)
                .ok_or_else(|| std::io::Error::other("invalid Trojan password hash")),
        }
    }
}

impl TrojanTcpHandler {
    /// Create a new handler for server use (with proxy_selector for routing)
    pub fn new_server(
        password: &str,
        shadowsocks_config: &Option<ShadowsocksConfig>,
        proxy_selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> Self {
        Self::new_inner(
            Authentication::Static(create_password_hash(password)),
            shadowsocks_config,
            Some(proxy_selector),
            Some(resolver),
            Some(resources.clone()),
        )
    }

    pub(crate) fn for_runtime(
        password: Option<&str>,
        managed: bool,
        shadowsocks: &Option<ShadowsocksConfig>,
        selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> std::io::Result<Self> {
        match (password, managed) {
            (Some(password), false) => Ok(Self::new_server(
                password,
                shadowsocks,
                selector,
                resolver,
                resources,
            )),
            (None, true) => Ok(Self::new_inner(
                Authentication::Managed(resources.inbound_access().clone()),
                shadowsocks,
                Some(selector),
                Some(resolver),
                Some(resources.clone()),
            )),
            _ => Err(std::io::Error::other(
                "invalid Trojan authentication policy",
            )),
        }
    }

    /// Create a new handler for client use (no proxy_selector needed)
    pub fn new_client(password: &str, shadowsocks_config: &Option<ShadowsocksConfig>) -> Self {
        Self::new_inner(
            Authentication::Static(create_password_hash(password)),
            shadowsocks_config,
            None,
            None,
            None,
        )
    }

    fn new_inner(
        authentication: Authentication,
        shadowsocks_config: &Option<ShadowsocksConfig>,
        proxy_selector: Option<Arc<ClientProxySelector>>,
        resolver: Option<Arc<dyn Resolver>>,
        resources: Option<Arc<crate::resources::ResourceScope>>,
    ) -> Self {
        let shadowsocks_data = shadowsocks_config.as_ref().map(Self::shadowsocks);

        Self {
            resources,
            authentication,
            shadowsocks_data,
            proxy_selector,
            resolver,
        }
    }

    fn shadowsocks(config: &ShadowsocksConfig) -> ShadowsocksData {
        match config {
            ShadowsocksConfig::Legacy {
                cipher,
                password: shadowsocks_password,
            } => {
                let key: Arc<Box<dyn ShadowsocksKey>> = Arc::new(Box::new(DefaultKey::new(
                    shadowsocks_password,
                    cipher.algorithm().key_len(),
                )));
                ShadowsocksData {
                    cipher: *cipher,
                    key,
                }
            }
            ShadowsocksConfig::Aead2022 { .. } => {
                panic!(
                    "Trojan does not support shadowsocks 2022 ciphers (checked during config validation)"
                )
            }
        }
    }
}

#[async_trait]
impl TcpServerHandler for TrojanTcpHandler {
    async fn setup_server_stream(
        &self,
        server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        let mut server_stream = self.wrap(server_stream);

        let mut stream_reader = StreamReader::new_with_buffer_size(400);

        // read the entire line rather than exactly 56 bytes, so that we can masquerade as an HTTP server
        // and handle the request as if it were a HTTP request.
        // TODO: implement http response
        let received_hash = stream_reader.read_line_bytes(&mut server_stream).await?;
        let session = self.authentication.authenticate(received_hash)?;
        authenticated_setup(session, self.server_request(server_stream, stream_reader)).await
    }
}

impl TrojanTcpHandler {
    fn wrap(&self, stream: Box<dyn AsyncStream>) -> Box<dyn AsyncStream> {
        let Some(ShadowsocksData { cipher, key }) = &self.shadowsocks_data else {
            return stream;
        };
        Box::new(ShadowsocksStream::new(
            stream,
            ShadowsocksStreamType::Aead,
            cipher.algorithm(),
            cipher.salt_len(),
            key.clone(),
            None,
        ))
    }
    fn check_command(command_type: u8) -> std::io::Result<()> {
        if command_type == CMD_UDP_ASSOCIATE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "UDP associate command is not supported",
            ));
        }

        if command_type != CMD_CONNECT {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Invalid command code: {command_type}"),
            ));
        }
        Ok(())
    }
    async fn destination(
        server_stream: &mut Box<dyn AsyncStream>,
        stream_reader: &mut StreamReader,
    ) -> std::io::Result<crate::address::NetLocation> {
        let command_type = stream_reader.read_u8(server_stream).await?;
        Self::check_command(command_type)?;
        let remote_location = read_location(server_stream, stream_reader).await?;

        let request_suffix = stream_reader.read_u16_be(server_stream).await?;
        if request_suffix != 0x0d0a {
            return Err(std::io::Error::other(format!(
                "Invalid request suffix bytes {request_suffix}"
            )));
        }
        Ok(remote_location)
    }
    fn mux(
        &self,
        server_stream: Box<dyn AsyncStream>,
        stream_reader: StreamReader,
    ) -> TcpServerSetupResult {
        let proxy_selector = self.selector();
        let resolver = self.resolver.clone().expect("resolver required for h2mux");
        let resources = self.server_resources();
        let initial_data = stream_reader.unparsed_data_owned();

        TcpServerSetupResult::Session(Box::pin(async move {
            if let Err(e) = handle_h2mux_session(
                crate::prepend_stream::PrependStream::new(server_stream, initial_data),
                false,
                proxy_selector,
                resolver,
                &resources,
            )
            .await
            {
                debug!("Trojan h2mux session ended: {}", e);
            }
        }))
    }
    fn server_resources(&self) -> Arc<crate::resources::ResourceScope> {
        self.resources
            .clone()
            .expect("resources required for server handler")
    }
    fn selector(&self) -> Arc<ClientProxySelector> {
        self.proxy_selector
            .clone()
            .expect("proxy_selector required for server handler")
    }
    async fn server_request(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
        mut stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        let remote_location = Self::destination(&mut server_stream, &mut stream_reader).await?;
        // Checks for h2mux magic destination
        if let Address::Hostname(host) = remote_location.address()
            && host == MUX_DESTINATION_HOST
            && remote_location.port() == MUX_DESTINATION_PORT
        {
            return Ok(self.mux(server_stream, stream_reader));
        }

        Ok(TcpServerSetupResult::TcpForward {
            remote_location,
            stream: server_stream,
            need_initial_flush: false,
            connection_success_response: None,
            connection_failure_response: None,
            initial_remote_data: stream_reader.unparsed_data_owned(),
            ingress: self.selector().into(),
        })
    }
}

const CRLF_BYTES: [u8; 2] = [0x0d, 0x0a];

#[async_trait]
impl TcpClientHandler for TrojanTcpHandler {
    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        let mut client_stream = self.wrap(client_stream);

        let location_bytes = write_location_to_vec(remote_location.location())?;
        // Xray's Trojan inbound requires the credentials in its first read.
        let Authentication::Static(password_hash) = &self.authentication else {
            return Err(std::io::Error::other("Trojan client requires a password"));
        };
        let mut header = Vec::with_capacity(password_hash.len() + location_bytes.len() + 5);
        header.extend_from_slice(password_hash);
        header.extend_from_slice(&CRLF_BYTES);
        header.push(CMD_CONNECT);
        header.extend_from_slice(&location_bytes);
        header.extend_from_slice(&CRLF_BYTES);
        write_all(&mut client_stream, &header).await?;
        client_stream.flush().await?;
        Ok(TcpClientSetupResult {
            client_stream,
            early_data: None,
        })
    }

    fn supports_udp_over_tcp(&self) -> bool {
        // TODO: Return true once setup_client_udp_bidirectional is implemented
        false
    }

    // TODO: Implement Trojan UDP-over-TCP
    // Trojan UDP uses a message-framed protocol where each packet has:
    // ATYPE + Address + Port + Length(2 bytes) + CRLF + Payload
    // async fn setup_client_udp_bidirectional(...)
}

pub(crate) fn create_password_hash(password: &str) -> Box<[u8]> {
    let digest = aws_lc_rs::digest::digest(&SHA224, password.as_bytes());
    let hash_bytes = digest.as_ref();
    let mut hex_str = String::with_capacity(hash_bytes.len() * 2);
    for b in hash_bytes {
        hex_str.push_str(&format!("{b:02x}"));
    }
    let hex_bytes = hex_str.into_bytes().into_boxed_slice();
    if hex_bytes.len() != 56 {
        panic!(
            "Invalid password hash length, expected 56, got {}",
            hex_bytes.len()
        );
    }
    hex_bytes
}

#[cfg(test)]
mod tests;
