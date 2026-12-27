use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::SystemTime;

use async_trait::async_trait;
use aws_lc_rs::aead::{
    AES_128_GCM, Aad, BoundKey, CHACHA20_POLY1305, OpeningKey, SealingKey, UnboundKey,
};
use aws_lc_rs::cipher::{
    AES_128, EncryptingKey as CipherEncryptingKey, EncryptionContext, UnboundCipherKey,
};
use bytes::BytesMut;
use rand::{Rng, RngExt};
use shake::Shake128;
use shake::digest::{ExtendableOutput, Update};
use tokio::io::AsyncWriteExt;

use super::fnv1a::Fnv1aHasher;
use super::inbound_key::InboundKey;
use super::md5::{compute_md5, create_chacha_key};
use super::nonce::{SingleUseNonce, VmessNonceSequence};
use super::vmess_stream::{ReadHeaderInfo, VmessStream};
use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::client_proxy_selector::ClientProxySelector;
use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT, handle_h2mux_session};
use crate::inbound_access::{AccessSession, InboundAccess, authenticated_setup};
use crate::resolver::Resolver;
use crate::routing::ingress::fixed::FixedUdpIngress;
use crate::routing::ingress::session::SessionUdpIngress;
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{
    TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};
use crate::util::{allocate_vec, write_all};
use crate::uuid_util::parse_uuid;
use crate::xudp::XudpMessageStream;

const TAG_LEN: usize = 16;
pub(super) const AUTH_ID_TIME_WINDOW_SECS: u64 = 120;

pub(super) fn unix_time_secs(time: SystemTime) -> std::io::Result<u64> {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| std::io::Error::other("system clock is before the Unix epoch"))
}

fn random_auth_id_timestamp(clock: &crate::clock::RuntimeClock) -> std::io::Result<u64> {
    let now = unix_time_secs(clock.now()?)?;
    Ok(rand::rng().random_range(
        now.saturating_sub(AUTH_ID_TIME_WINDOW_SECS)..=now.saturating_add(AUTH_ID_TIME_WINDOW_SECS),
    ))
}

// VMess protocol command types
const COMMAND_TCP: u8 = 1;
const COMMAND_UDP: u8 = 2;
const COMMAND_MUX: u8 = 3; // MUX/XUDP mode

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DataCipher {
    Any,
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
}

impl TryFrom<&str> for DataCipher {
    type Error = std::io::Error;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        Ok(match name {
            "" | "any" => DataCipher::Any,
            "aes-128-gcm" => DataCipher::Aes128Gcm,
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => DataCipher::ChaCha20Poly1305,
            "none" => DataCipher::None,
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unsupported VMess cipher: {name}"),
                ));
            }
        })
    }
}

pub struct VmessTcpServerHandler {
    replay: Arc<super::Replay>,
    resources: Arc<crate::resources::ResourceScope>,
    data_cipher: DataCipher,
    authentication: VmessAuthentication,
    udp_enabled: bool,
    proxy_selector: Arc<ClientProxySelector>,
    fixed_udp: FixedUdpIngress,
    session_udp: SessionUdpIngress,
    resolver: Arc<dyn Resolver>,
    legacy_xudp_resolver: Option<Arc<dyn Resolver>>,
}

pub(crate) struct VmessRoutes {
    pub selector: Arc<ClientProxySelector>,
    pub fixed_udp: FixedUdpIngress,
    pub session_udp: SessionUdpIngress,
}

pub(crate) enum VmessAuthentication {
    Static(Box<InboundKey>),
    Managed(Arc<InboundAccess>),
}

type Authenticated = ([u8; 16], Option<AccessSession>);
type TimedIdentity = ([u8; 16], u64, Option<AccessSession>);

impl VmessAuthentication {
    pub(crate) fn for_runtime(
        user_id: Option<&str>,
        managed: bool,
        resources: &crate::resources::ResourceScope,
    ) -> std::io::Result<Self> {
        match (user_id, managed) {
            (Some(user_id), false) => Ok(Self::Static(Box::new(InboundKey::new(&parse_uuid(
                user_id,
            )?)))),
            (None, true) => Ok(Self::Managed(resources.inbound_access().clone())),
            _ => Err(std::io::Error::other("invalid VMess authentication policy")),
        }
    }

    fn identify(
        &self,
        auth_id: [u8; 16],
        replay: &super::Replay,
    ) -> std::io::Result<Authenticated> {
        let (key, timestamp, session) = match self {
            Self::Static(key) => (key.instruction(), key.timestamp(auth_id)?, None),
            Self::Managed(access) => identify_managed(access, auth_id, replay.now()?)?,
        };
        replay.admit(key, auth_id, timestamp)?;
        Ok((key, session))
    }

    #[cfg(test)]
    fn static_timestamp(&self, auth_id: [u8; 16]) -> std::io::Result<u64> {
        let Self::Static(key) = self else {
            panic!("expected static test key")
        };
        key.timestamp(auth_id).map_err(Into::into)
    }
}

fn identify_managed(
    access: &InboundAccess,
    auth_id: [u8; 16],
    now: u64,
) -> std::io::Result<TimedIdentity> {
    let (_permit, candidates) = access.vmess_candidates().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "VMess authentication is busy",
        )
    })?;
    for (digest, key) in candidates.iter() {
        if let Ok(timestamp) = key.timestamp(auth_id)
            && timestamp.abs_diff(now) <= AUTH_ID_TIME_WINDOW_SECS
            && let Some(session) = access.login(*digest)
        {
            return Ok((key.instruction(), timestamp, Some(session)));
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "VMess admission denied",
    ))
}

impl std::fmt::Debug for VmessTcpServerHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessTcpServerHandler")
            .field("data_cipher", &self.data_cipher)
            .field("udp_enabled", &self.udp_enabled)
            .finish_non_exhaustive()
    }
}

impl VmessTcpServerHandler {
    #[cfg(test)]
    pub fn new(
        cipher_name: &str,
        user_id: &str,
        udp_enabled: bool,
        proxy_selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> std::io::Result<Self> {
        let clock = Arc::default();
        let factory = crate::tcp::chain_builder::ClientTransportFactory::new(
            resources,
            crate::thread_util::WorkerCount::STANDALONE,
            &clock,
            &crate::socket_util::EgressSockets::Standalone,
        );
        Self::with_replay(
            cipher_name,
            user_id,
            udp_enabled,
            (Self::routes(proxy_selector), resolver),
            &factory,
            Arc::new(super::Replay::new(clock.clone())),
        )
    }

    #[cfg(test)]
    fn routes(proxy_selector: Arc<ClientProxySelector>) -> VmessRoutes {
        VmessRoutes {
            fixed_udp: FixedUdpIngress::new(proxy_selector.clone()),
            session_udp: SessionUdpIngress::new(proxy_selector.clone()),
            selector: proxy_selector,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_replay(
        cipher_name: &str,
        user_id: &str,
        udp_enabled: bool,
        routing: (VmessRoutes, Arc<dyn Resolver>),
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
        replay: Arc<super::Replay>,
    ) -> std::io::Result<Self> {
        let authentication =
            VmessAuthentication::for_runtime(Some(user_id), false, factory.resources())?;
        Self::for_runtime(
            cipher_name,
            authentication,
            udp_enabled,
            routing,
            factory,
            replay,
        )
    }

    pub(crate) fn for_runtime(
        cipher_name: &str,
        authentication: VmessAuthentication,
        udp_enabled: bool,
        (routes, resolver): (VmessRoutes, Arc<dyn Resolver>),
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
        replay: Arc<super::Replay>,
    ) -> std::io::Result<Self> {
        Ok(Self {
            resources: factory.resources().clone(),
            legacy_xudp_resolver: crate::xudp::legacy_resolver(
                udp_enabled,
                &routes.selector,
                factory,
            ),
            replay,
            data_cipher: DataCipher::try_from(cipher_name)?,
            authentication,
            udp_enabled,
            proxy_selector: routes.selector,
            fixed_udp: routes.fixed_udp,
            session_udp: routes.session_udp,
            resolver,
        })
    }
}

#[async_trait]
impl TcpServerHandler for VmessTcpServerHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        let mut stream_reader = StreamReader::new_with_buffer_size(8192);

        let mut cert_hash = [0u8; 16];
        stream_reader
            .read_slice_into(&mut server_stream, &mut cert_hash)
            .await?;

        let (instruction_key, session) = self.authentication.identify(cert_hash, &self.replay)?;
        authenticated_setup(
            session,
            self.server_request(server_stream, stream_reader, cert_hash, instruction_key),
        )
        .await
    }
}

mod server;
mod session;
struct AeadHeaderReader {
    server_stream: Box<dyn AsyncStream>,
    decrypted_header: Vec<u8>,
    cursor: usize,
}

impl AeadHeaderReader {
    fn read_slice_into(&mut self, data: &mut [u8]) -> std::io::Result<()> {
        let len = data.len();
        let chunk = self
            .decrypted_header
            .get(self.cursor..)
            .and_then(|remaining| remaining.get(..len))
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "truncated VMess header")
            })?;
        data.copy_from_slice(chunk);
        self.cursor += len;
        Ok(())
    }

    fn into_stream(self) -> Box<dyn AsyncStream> {
        self.server_stream
    }
}

pub struct VmessTcpClientHandler {
    clock: Arc<crate::clock::RuntimeClock>,
    data_cipher: DataCipher,
    instruction_key: [u8; 16],
    aead_encrypting_key: CipherEncryptingKey,
    udp_enabled: bool,
}

impl std::fmt::Debug for VmessTcpClientHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessTcpClientHandler")
            .field("data_cipher", &self.data_cipher)
            .field("udp_enabled", &self.udp_enabled)
            .finish_non_exhaustive()
    }
}

impl VmessTcpClientHandler {
    #[cfg(test)]
    pub fn new(cipher_name: &str, user_id: &str, udp_enabled: bool) -> std::io::Result<Self> {
        Self::with_clock(
            cipher_name,
            user_id,
            udp_enabled,
            Arc::new(crate::clock::RuntimeClock::default()),
        )
    }

    pub(crate) fn with_clock(
        cipher_name: &str,
        user_id: &str,
        udp_enabled: bool,
        clock: Arc<crate::clock::RuntimeClock>,
    ) -> std::io::Result<Self> {
        let mut user_id_bytes = parse_uuid(user_id)?;
        user_id_bytes.extend(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let instruction_key: [u8; 16] = compute_md5(&user_id_bytes);

        let derived_key = super::sha2::kdf(&instruction_key, &[b"AES Auth ID Encryption"]);
        let unbound_key = UnboundCipherKey::new(&AES_128, &derived_key[0..16]).unwrap();
        let aead_encrypting_key = CipherEncryptingKey::ecb(unbound_key).unwrap();

        Ok(Self {
            clock,
            data_cipher: DataCipher::try_from(cipher_name)?,
            aead_encrypting_key,
            instruction_key,
            udp_enabled,
        })
    }
}

mod client;

#[cfg(test)]
mod header_tests;
