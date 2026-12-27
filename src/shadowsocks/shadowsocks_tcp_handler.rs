use std::sync::Arc;

use async_trait::async_trait;
use log::debug;
use parking_lot::Mutex;
use rand::{Rng, RngExt};
use tokio::io::AsyncWriteExt;

use super::salt_checker::SaltChecker;
use super::timed_salt_checker::TimedSaltChecker;
use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::AsyncMessageStream;
use crate::async_stream::AsyncStream;
use crate::client_proxy_selector::ClientProxySelector;
use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT, handle_h2mux_session};
use crate::resolver::Resolver;
use crate::routing::ingress::fixed::FixedUdpIngress;
use crate::routing::ingress::targeted::TargetedUdpIngress;
use crate::socks_handler::{read_location, write_location_to_vec};
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{
    TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};
use crate::uot::{UOT_V1_MAGIC_ADDRESS, UOT_V2_MAGIC_ADDRESS, UotV1ServerStream, UotV2Stream};
use crate::util::write_all;

use super::blake3_key::Blake3Key;
use super::default_key::DefaultKey;
use super::shadowsocks_cipher::ShadowsocksCipher;
use super::shadowsocks_key::ShadowsocksKey;
use super::shadowsocks_stream::ShadowsocksStream;
use super::shadowsocks_stream_type::ShadowsocksStreamType;

#[derive(Debug)]
pub struct ShadowsocksTcpHandler {
    clock: Option<Arc<crate::clock::RuntimeClock>>,
    resources: Option<Arc<crate::resources::ResourceScope>>,
    cipher: ShadowsocksCipher,
    key: Arc<Box<dyn ShadowsocksKey>>,
    aead2022: bool,
    salt_checker: Option<Arc<Mutex<dyn SaltChecker>>>,
    udp_enabled: bool,
    /// Proxy selector for server handler use. None when used as client handler.
    proxy_selector: Option<Arc<ClientProxySelector>>,
    fixed_udp: Option<FixedUdpIngress>,
    targeted_udp: Option<TargetedUdpIngress>,
    /// DNS resolver for h2mux sessions. None when used as client handler.
    resolver: Option<Arc<dyn Resolver>>,
}

impl ShadowsocksTcpHandler {
    /// Create a new handler for server use (with proxy_selector for routing)
    pub fn new_server(
        cipher: ShadowsocksCipher,
        password: &str,
        udp_enabled: bool,
        (proxy_selector, fixed_udp, targeted_udp): (
            Arc<ClientProxySelector>,
            FixedUdpIngress,
            TargetedUdpIngress,
        ),
        resolver: Arc<dyn Resolver>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> Self {
        let key: Arc<Box<dyn ShadowsocksKey>> = Arc::new(Box::new(DefaultKey::new(
            password,
            cipher.algorithm().key_len(),
        )));
        Self {
            resources: Some(resources.clone()),
            cipher,
            key,
            clock: None,
            aead2022: false,
            salt_checker: Some(Arc::new(Mutex::new(TimedSaltChecker::new(60)))),
            udp_enabled,
            proxy_selector: Some(proxy_selector),
            fixed_udp: Some(fixed_udp),
            targeted_udp: Some(targeted_udp),
            resolver: Some(resolver),
        }
    }

    /// Create a new handler for client use (no proxy_selector needed)
    pub fn new_client(cipher: ShadowsocksCipher, password: &str, udp_enabled: bool) -> Self {
        let key: Arc<Box<dyn ShadowsocksKey>> = Arc::new(Box::new(DefaultKey::new(
            password,
            cipher.algorithm().key_len(),
        )));
        Self {
            resources: None,
            cipher,
            key,
            clock: None,
            aead2022: false,
            salt_checker: Some(Arc::new(Mutex::new(TimedSaltChecker::new(60)))),
            udp_enabled,
            proxy_selector: None,
            fixed_udp: None,
            targeted_udp: None,
            resolver: None,
        }
    }

    /// Create a new AEAD2022 handler for server use
    pub fn new_aead2022_server(
        cipher: ShadowsocksCipher,
        key_bytes: &[u8],
        udp_enabled: bool,
        (proxy_selector, fixed_udp, targeted_udp): (
            Arc<ClientProxySelector>,
            FixedUdpIngress,
            TargetedUdpIngress,
        ),
        resolver: Arc<dyn Resolver>,
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
    ) -> Self {
        let key: Arc<Box<dyn ShadowsocksKey>> = Arc::new(Box::new(Blake3Key::new(
            key_bytes.to_vec().into_boxed_slice(),
            cipher.algorithm().key_len(),
        )));
        Self {
            resources: Some(factory.resources().clone()),
            cipher,
            key,
            clock: Some(factory.clock().clone()),
            aead2022: true,
            salt_checker: Some(Arc::new(Mutex::new(TimedSaltChecker::new(61)))),
            udp_enabled,
            proxy_selector: Some(proxy_selector),
            fixed_udp: Some(fixed_udp),
            targeted_udp: Some(targeted_udp),
            resolver: Some(resolver),
        }
    }

    /// Create a new AEAD2022 handler for client use
    pub fn new_aead2022_client(
        cipher: ShadowsocksCipher,
        key_bytes: &[u8],
        identity_keys: Vec<Box<[u8]>>,
        udp_enabled: bool,
        clock: Arc<crate::clock::RuntimeClock>,
    ) -> Self {
        let key: Arc<Box<dyn ShadowsocksKey>> = Arc::new(Box::new(
            Blake3Key::new(
                key_bytes.to_vec().into_boxed_slice(),
                cipher.algorithm().key_len(),
            )
            .with_identity_keys(identity_keys),
        ));
        Self {
            resources: None,
            cipher,
            key,
            clock: Some(clock),
            aead2022: true,
            salt_checker: Some(Arc::new(Mutex::new(TimedSaltChecker::new(61)))),
            udp_enabled,
            proxy_selector: None,
            fixed_udp: None,
            targeted_udp: None,
            resolver: None,
        }
    }
}

mod server;
#[async_trait]
impl TcpServerHandler for ShadowsocksTcpHandler {
    async fn setup_server_stream(
        &self,
        server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        let stream_type = if self.aead2022 {
            ShadowsocksStreamType::AEAD2022Server
        } else {
            ShadowsocksStreamType::Aead
        };
        let stream = self.stream(server_stream, stream_type);
        self.request(stream).await
    }
}
impl ShadowsocksTcpHandler {
    fn stream(
        &self,
        stream: Box<dyn AsyncStream>,
        stream_type: ShadowsocksStreamType,
    ) -> ShadowsocksStream {
        ShadowsocksStream::new(
            stream,
            stream_type,
            self.cipher.algorithm(),
            self.cipher.salt_len(),
            self.key.clone(),
            self.salt_checker.clone(),
        )
        .with_clock(self.clock.clone())
    }
    fn client(&self, stream: Box<dyn AsyncStream>) -> Box<dyn AsyncStream> {
        let stream_type = if self.aead2022 {
            ShadowsocksStreamType::AEAD2022Client
        } else {
            ShadowsocksStreamType::Aead
        };
        Box::new(self.stream(stream, stream_type))
    }
    fn encode_location(&self, location: &NetLocation) -> std::io::Result<Vec<u8>> {
        let mut location_vec = write_location_to_vec(location)?;
        if self.aead2022 {
            let location_len = location_vec.len();

            let mut rng = rand::rng();
            let padding_len: usize = rng.random_range(1..=900);
            location_vec.resize(location_len + padding_len + 2, 0);

            let padding_len_bytes = (padding_len as u16).to_be_bytes();
            location_vec[location_len..location_len + 2].copy_from_slice(&padding_len_bytes);

            rng.fill_bytes(&mut location_vec[location_len + 2..]);
        }
        Ok(location_vec)
    }
}

#[async_trait]
impl TcpClientHandler for ShadowsocksTcpHandler {
    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        let mut client_stream = self.client(client_stream);
        let location_vec = self.encode_location(remote_location.location())?;
        write_all(&mut client_stream, &location_vec).await?;
        client_stream.flush().await?;

        Ok(TcpClientSetupResult {
            client_stream,
            early_data: None,
        })
    }

    fn supports_udp_over_tcp(&self) -> bool {
        self.udp_enabled
    }

    async fn setup_client_udp_bidirectional(
        &self,
        client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        let mut client_stream = self.client(client_stream);
        // UoT V2 connect mode: Single destination. Writes magic address first.
        let magic_location =
            NetLocation::new(Address::Hostname(UOT_V2_MAGIC_ADDRESS.to_string()), 0);
        let location_vec = self.encode_location(&magic_location)?;
        write_all(&mut client_stream, &location_vec).await?;

        // Writes UoT V2 request header: isConnect(1) + SOCKS address
        let mut uot_header = Vec::with_capacity(64);
        uot_header.push(1u8); // isConnect = 1 (connect mode)
        let target_bytes = write_location_to_vec(target.location())?;
        uot_header.extend_from_slice(&target_bytes);
        write_all(&mut client_stream, &uot_header).await?;
        client_stream.flush().await?;

        // Uses UotV2Stream for length-prefixed packets
        let message_stream = UotV2Stream::new(client_stream);

        Ok(Box::new(message_stream))
    }
}

#[cfg(test)]
mod replay_tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn classic_client_rejects_authenticated_response_replays() {
        let handler = ShadowsocksTcpHandler::new_client(
            ShadowsocksCipher::try_from("aes-128-gcm").unwrap(),
            "test",
            false,
        );
        let wire = response(&handler).await;
        for attempt in 0..3 {
            check_replay(&handler, wire.clone(), attempt).await;
        }
    }
    async fn response(handler: &ShadowsocksTcpHandler) -> Vec<u8> {
        let (transport, mut wire_reader) = tokio::io::duplex(4096);
        let mut response = ShadowsocksStream::new(
            Box::new(transport),
            ShadowsocksStreamType::Aead,
            handler.cipher.algorithm(),
            handler.cipher.salt_len(),
            handler.key.clone(),
            None,
        );
        response.write_all(b"hello").await.unwrap();
        response.flush().await.unwrap();
        let mut wire = vec![0; handler.cipher.salt_len() + 2 + 16 + 5 + 16];
        wire_reader.read_exact(&mut wire).await.unwrap();
        wire
    }
    async fn check_replay(handler: &ShadowsocksTcpHandler, mut packet: Vec<u8>, attempt: u8) {
        let (transport, mut peer) = tokio::io::duplex(4096);
        let mut client = handler
            .setup_client_tcp_stream(Box::new(transport), target())
            .await
            .unwrap()
            .client_stream;
        if attempt == 0 {
            *packet.last_mut().unwrap() ^= 1;
        }
        peer.write_all(&packet).await.unwrap();
        let mut plaintext = [0; 5];
        let result = client.read_exact(&mut plaintext).await;
        if attempt == 1 {
            result.unwrap();
            assert_eq!(&plaintext, b"hello");
        } else {
            assert!(result.is_err());
        }
    }
    fn target() -> ResolvedLocation {
        NetLocation::from_str("127.0.0.1:80", None).unwrap().into()
    }
}
