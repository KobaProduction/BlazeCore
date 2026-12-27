use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use argon2::{Config as Argon2Config, ThreadMode, Variant, Version};
use async_trait::async_trait;
use log::debug;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};

use super::snell_fixed_target_stream::SnellFixedTargetStream;
use super::snell_udp_stream::{SnellUdpClientStream, SnellUdpStream};
use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::AsyncStream;
use crate::async_stream::{AsyncMessageStream, AsyncReadMessage};
use crate::client_proxy_selector::ClientProxySelector;
use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT, handle_h2mux_session};
use crate::resolver::Resolver;
use crate::routing::ingress::targeted::TargetedUdpIngress;
use crate::shadowsocks::{
    ShadowsocksCipher, ShadowsocksKey, ShadowsocksStream, ShadowsocksStreamType,
};
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{
    TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};
use crate::util::write_all;

const SNELL_SALT_LEN: usize = 16;

// Handshake reads must not coalesce the following UDP packet into the header buffer.
struct HeaderReader<'a>(&'a mut ShadowsocksStream);

impl AsyncRead for HeaderReader<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.get_mut().0).poll_read_message(cx, buf)
    }
}

// Snell protocol Argon2 parameters
// ref: https://github.com/icpz/open-snell/blob/master/components/aead/cipher.go#L48
const SNELL_ARGON2_CONFIG: Argon2Config<'static> = Argon2Config {
    variant: Variant::Argon2id,
    version: Version::Version13,
    mem_cost: 8,  // 8 KB
    time_cost: 3, // 3 iterations
    lanes: 1,     // parallelism = 1
    thread_mode: ThreadMode::Sequential,
    secret: &[],
    ad: &[],
    hash_length: 32,
};

#[derive(Debug, Clone)]
struct SnellKey {
    password_bytes: Box<[u8]>,
    key_len: usize,
}

impl SnellKey {
    pub fn new(password: &str, key_len: usize) -> Self {
        Self {
            password_bytes: password.as_bytes().to_vec().into_boxed_slice(),
            key_len,
        }
    }
}

impl ShadowsocksKey for SnellKey {
    fn create_session_key(&self, salt: &[u8]) -> Box<[u8]> {
        let output = argon2::hash_raw(&self.password_bytes, salt, &SNELL_ARGON2_CONFIG).unwrap();

        if self.key_len == 32 {
            output.into_boxed_slice()
        } else {
            output[0..self.key_len].to_vec().into_boxed_slice()
        }
    }
}

#[derive(Debug)]
pub struct SnellServerHandler {
    resources: Arc<crate::resources::ResourceScope>,
    cipher: ShadowsocksCipher,
    key: Arc<Box<dyn ShadowsocksKey>>,
    udp_enabled: bool,
    proxy_selector: Arc<ClientProxySelector>,
    targeted_udp: TargetedUdpIngress,
    resolver: Arc<dyn Resolver>,
}

impl SnellServerHandler {
    pub fn new(
        cipher: ShadowsocksCipher,
        password: &str,
        udp_enabled: bool,
        (proxy_selector, targeted_udp): (Arc<ClientProxySelector>, TargetedUdpIngress),
        resolver: Arc<dyn Resolver>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> Self {
        let key: Arc<Box<dyn ShadowsocksKey>> = Arc::new(Box::new(SnellKey::new(
            password,
            cipher.algorithm().key_len(),
        )));
        Self {
            cipher,
            key,
            udp_enabled,
            proxy_selector,
            targeted_udp,
            resolver,
            resources: resources.clone(),
        }
    }
}

const TCP_TUNNEL_RESPONSE: &[u8] = &[0x0];
const UDP_READY_RESPONSE: &[u8] = TCP_TUNNEL_RESPONSE;

#[async_trait]
impl TcpServerHandler for SnellServerHandler {
    async fn setup_server_stream(
        &self,
        server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        let mut stream = wrap(server_stream, self.cipher, self.key.clone());
        let mut reader = StreamReader::new_with_buffer_size(400);
        let command = read_command(&mut reader, &mut stream).await?;
        let udp = self.is_udp(command, &mut stream).await?;
        skip_id(&mut reader, &mut stream).await?;
        if udp {
            return self.udp(stream).await;
        }
        let remote_location = destination(&mut reader, &mut stream).await?;
        self.tcp(stream, reader, remote_location).await
    }
}
fn wrap(
    stream: Box<dyn AsyncStream>,
    cipher: ShadowsocksCipher,
    key: Arc<Box<dyn ShadowsocksKey>>,
) -> ShadowsocksStream {
    ShadowsocksStream::new(
        stream,
        ShadowsocksStreamType::Aead,
        cipher.algorithm(),
        SNELL_SALT_LEN,
        key,
        None,
    )
}
async fn read_command(
    stream_reader: &mut StreamReader,
    stream: &mut ShadowsocksStream,
) -> std::io::Result<u8> {
    let mut header_stream = HeaderReader(stream);
    let version = stream_reader.read_u8(&mut header_stream).await?;
    if version != 1 {
        return Err(std::io::Error::other(format!(
            "unexpected snell version: {version}"
        )));
    }
    stream_reader.read_u8(&mut header_stream).await
}
async fn skip_id(
    stream_reader: &mut StreamReader,
    stream: &mut ShadowsocksStream,
) -> std::io::Result<()> {
    let mut header_stream = HeaderReader(stream);
    let client_id_len = stream_reader.read_u8(&mut header_stream).await?;
    if client_id_len > 0 {
        stream_reader
            .read_slice(&mut header_stream, client_id_len as usize)
            .await?;
    }
    Ok(())
}
async fn destination(
    stream_reader: &mut StreamReader,
    stream: &mut ShadowsocksStream,
) -> std::io::Result<NetLocation> {
    let mut header_stream = HeaderReader(stream);
    let hostname_len = stream_reader.read_u8(&mut header_stream).await? as usize;

    let hostname_and_port_bytes = stream_reader
        .read_slice(&mut header_stream, hostname_len + 2)
        .await?;
    let hostname_str =
        std::str::from_utf8(&hostname_and_port_bytes[..hostname_len]).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Failed to decode hostname: {e}"),
            )
        })?;
    let port = u16::from_be_bytes(hostname_and_port_bytes[hostname_len..].try_into().unwrap());

    let remote_location = NetLocation::new(crate::address::parse_address(hostname_str)?, port);
    Ok(remote_location)
}
impl SnellServerHandler {
    async fn is_udp(
        &self,
        command_type: u8,
        server_stream: &mut ShadowsocksStream,
    ) -> std::io::Result<bool> {
        match command_type {
            0 => {
                write_all(server_stream, &[0x01]).await?;
                server_stream.flush().await?;
                Err(std::io::Error::other("responded to ping"))
            }
            1 | 5 => Ok(false),
            6 if self.udp_enabled => Ok(true),
            6 => Err(std::io::Error::other("snell UDP requested but not enabled")),
            unknown_command => Err(std::io::Error::other(format!(
                "Got unknown command: {unknown_command}"
            ))),
        }
    }
    async fn tcp(
        &self,
        server_stream: ShadowsocksStream,
        stream_reader: StreamReader,
        remote_location: NetLocation,
    ) -> std::io::Result<TcpServerSetupResult> {
        if let Address::Hostname(host) = remote_location.address()
            && host == MUX_DESTINATION_HOST
            && remote_location.port() == MUX_DESTINATION_PORT
        {
            return self.mux(server_stream, stream_reader).await;
        }
        Ok(TcpServerSetupResult::TcpForward {
            remote_location,
            stream: Box::new(server_stream),

            // flush the tunnel response
            need_initial_flush: true,
            connection_success_response: Some(TCP_TUNNEL_RESPONSE.to_vec().into_boxed_slice()),
            connection_failure_response: None,
            initial_remote_data: stream_reader.unparsed_data_owned(),
            ingress: (self.proxy_selector.clone()).into(),
        })
    }
    async fn mux(
        &self,
        mut server_stream: ShadowsocksStream,
        stream_reader: StreamReader,
    ) -> std::io::Result<TcpServerSetupResult> {
        // Send Snell success response before spawning h2mux session
        write_all(&mut server_stream, TCP_TUNNEL_RESPONSE).await?;
        server_stream.flush().await?;
        let input = crate::prepend_stream::PrependStream::new(
            server_stream,
            stream_reader.unparsed_data_owned(),
        );
        let proxy_selector = self.proxy_selector.clone();
        let resolver = self.resolver.clone();
        let udp_enabled = self.udp_enabled;
        let resources = self.resources.clone();
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            if let Err(e) =
                handle_h2mux_session(input, udp_enabled, proxy_selector, resolver, &resources).await
            {
                debug!("Snell h2mux session ended: {}", e);
            }
        })))
    }
    async fn udp(
        &self,
        mut server_stream: ShadowsocksStream,
    ) -> std::io::Result<TcpServerSetupResult> {
        write_all(&mut server_stream, UDP_READY_RESPONSE).await?;

        let peer = server_stream.peer_addr();
        let udp_stream = SnellUdpStream::new(
            Box::new(server_stream),
            ShadowsocksStreamType::Aead.max_payload_len(),
        )
        .with_peer(peer);

        Ok(TcpServerSetupResult::MultiDirectionalUdp {
            stream: Box::new(udp_stream),
            need_initial_flush: true,
            ingress: self.targeted_udp.clone(),
        })
    }
}

#[derive(Debug)]
pub struct SnellClientHandler {
    cipher: ShadowsocksCipher,
    key: Arc<Box<dyn ShadowsocksKey>>,
    udp_enabled: bool,
}

impl SnellClientHandler {
    pub fn new(cipher: ShadowsocksCipher, password: &str, udp_enabled: bool) -> Self {
        let key: Arc<Box<dyn ShadowsocksKey>> = Arc::new(Box::new(SnellKey::new(
            password,
            cipher.algorithm().key_len(),
        )));
        Self {
            cipher,
            key,
            udp_enabled,
        }
    }
}

#[async_trait]
impl TcpClientHandler for SnellClientHandler {
    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        let mut client_stream: Box<dyn AsyncStream> =
            Box::new(wrap(client_stream, self.cipher, self.key.clone()));
        write_connect(&mut client_stream, remote_location).await?;
        read_ready(&mut client_stream, "tunnel", "tunnel").await?;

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
        let mut ss_stream = wrap(client_stream, self.cipher, self.key.clone());
        write_all(&mut ss_stream, &[1, 6, 0]).await?;
        ss_stream.flush().await?;
        read_ready(&mut ss_stream, "UDP ready", "UDP-ready").await?;

        // Wraps multi-directional Snell UDP with a fixed target adapter for single-target mode.
        let max_payload_size = ShadowsocksStreamType::Aead.max_payload_len();
        let snell_udp_client_stream =
            SnellUdpClientStream::new(Box::new(ss_stream), max_payload_size);
        let fixed_target_stream =
            SnellFixedTargetStream::new(snell_udp_client_stream, target.into_location());

        Ok(Box::new(fixed_target_stream))
    }
}
async fn write_connect(
    client_stream: &mut Box<dyn AsyncStream>,
    remote_location: ResolvedLocation,
) -> std::io::Result<()> {
    let hostname_bytes = remote_location.address().to_string().into_bytes();

    if hostname_bytes.len() > 255 {
        return Err(std::io::Error::other("hostname is too long"));
    }
    write_all(client_stream, &[1, 1, 0, hostname_bytes.len() as u8]).await?;
    write_all(client_stream, &hostname_bytes).await?;
    write_all(
        client_stream,
        &remote_location.location().port().to_be_bytes(),
    )
    .await?;
    client_stream.flush().await
}
async fn read_ready(
    stream: &mut (impl AsyncRead + Unpin),
    expected: &str,
    kind: &str,
) -> std::io::Result<()> {
    let mut response = [0u8; 1];
    let n = stream.read(&mut response).await?;
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!("unexpected EOF when reading {expected} response"),
        ));
    }

    if response[0] != 0 {
        return Err(std::io::Error::other(format!(
            "Got non-{kind} response ({})",
            response[0]
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
