use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use async_trait::async_trait;
use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD},
};
use rustc_hash::FxHashMap;
use tokio::io::AsyncWriteExt;

use super::early_data::{
    AUTO_EARLY_DATA_HEADER, AUTO_MAX_EARLY_DATA, EarlyData, MAX_HTTP, MAX_HTTP_LINES, MAX_LINE,
};
use super::early_stream::EarlyWebsocketStream;
use super::websocket_stream::WebsocketStream;
use crate::address::ResolvedLocation;
use crate::async_stream::AsyncMessageStream;
use crate::async_stream::AsyncStream;
use crate::config::WebsocketPingType;
use crate::prepend_stream::PrependStream;
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{
    ClientTransport, TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};

#[derive(Debug)]
pub struct WebsocketServerTarget {
    pub matching_path: Option<String>,
    pub matching_headers: Option<FxHashMap<String, String>>,
    pub early_data: EarlyData,
    pub ping_type: WebsocketPingType,
    pub handler: Box<dyn TcpServerHandler>,
}

#[derive(Debug)]
pub struct WebsocketTcpServerHandler {
    server_targets: Vec<WebsocketServerTarget>,
}

impl WebsocketTcpServerHandler {
    pub fn new(server_targets: Vec<WebsocketServerTarget>) -> Self {
        Self { server_targets }
    }
}

async fn reject_upgrade(stream: &mut Box<dyn AsyncStream>, status: &str) -> std::io::Error {
    let version = if status.starts_with("426") {
        "Sec-WebSocket-Version: 13\r\n"
    } else {
        ""
    };
    let response =
        format!("HTTP/1.1 {status}\r\n{version}Content-Length: 0\r\nConnection: close\r\n\r\n");
    if let Err(error) = stream.write_all(response.as_bytes()).await {
        return error;
    }
    if let Err(error) = stream.flush().await {
        return error;
    }
    std::io::Error::new(std::io::ErrorKind::InvalidData, status.to_owned())
}

fn has_token(headers: &HashMap<String, String>, name: &str, token: &str) -> bool {
    headers.get(name).is_some_and(|value| {
        value
            .split(',')
            .any(|part| part.trim().eq_ignore_ascii_case(token))
    })
}

#[cfg(test)]
mod request_tests;

mod server;

#[derive(Debug)]
pub struct WebsocketTcpClientHandler {
    handshake: Arc<ClientHandshake>,
    handler: Box<dyn TcpClientHandler>,
}

#[derive(Clone, Debug)]
pub(super) struct ClientHandshake {
    authority: String,
    matching_path: Option<String>,
    matching_headers: Option<FxHashMap<String, String>>,
    pub ping_type: WebsocketPingType,
    pub early_data: EarlyData,
}

impl WebsocketTcpClientHandler {
    pub fn new(
        authority: String,
        matching_path: Option<String>,
        matching_headers: Option<FxHashMap<String, String>>,
        ping_type: WebsocketPingType,
        handler: Box<dyn TcpClientHandler>,
    ) -> Self {
        Self {
            handshake: Arc::new(ClientHandshake {
                authority,
                matching_path,
                matching_headers,
                ping_type,
                early_data: EarlyData::default(),
            }),
            handler,
        }
    }

    pub fn with_early_data(mut self, max: usize, header: Option<&str>) -> Self {
        Arc::make_mut(&mut self.handshake).early_data = EarlyData::new(max, header);
        self
    }

    async fn setup_client_stream_common(
        &self,
        client_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<Box<dyn AsyncStream>> {
        if self.handshake.early_data.max > 0 {
            Ok(Box::new(EarlyWebsocketStream::new(
                client_stream,
                self.handshake.clone(),
            )))
        } else {
            Ok(Box::new(self.handshake.upgrade(client_stream, &[]).await?))
        }
    }
}

mod client;

#[async_trait]
impl TcpClientHandler for WebsocketTcpClientHandler {
    fn has_session_pool(&self) -> bool {
        self.handler.has_session_pool()
    }

    async fn connect_client_tcp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        let transport = transport.wrap(|stream| self.setup_client_stream_common(stream));
        self.handler.connect_client_tcp(transport, target).await
    }

    async fn connect_client_udp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        let transport = transport.wrap(|stream| self.setup_client_stream_common(stream));
        self.handler.connect_client_udp(transport, target).await
    }

    async fn prepare_target(
        &self,
        target: ResolvedLocation,
        resolver: &std::sync::Arc<dyn crate::resolver::Resolver>,
    ) -> std::io::Result<ResolvedLocation> {
        self.handler.prepare_target(target, resolver).await
    }

    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        let websocket_stream = self.setup_client_stream_common(client_stream).await?;
        self.handler
            .setup_client_tcp_stream(websocket_stream, remote_location)
            .await
    }

    fn supports_udp_over_tcp(&self) -> bool {
        self.handler.supports_udp_over_tcp()
    }

    async fn setup_client_udp_bidirectional(
        &self,
        client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        let websocket_stream = self.setup_client_stream_common(client_stream).await?;
        self.handler
            .setup_client_udp_bidirectional(websocket_stream, target)
            .await
    }
}

struct ParsedHttpData {
    first_line: String,
    headers: HashMap<String, String>,
    stream_reader: StreamReader,
    duplicates: HashSet<String>,
}

mod parser;

fn create_websocket_key() -> String {
    let key: [u8; 16] = rand::random();
    BASE64.encode(key)
}

fn create_websocket_key_response(key: String) -> String {
    const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut input = key.into_bytes();
    input.extend_from_slice(WS_GUID);
    let hash = digest(&SHA1_FOR_LEGACY_USE_ONLY, &input);
    BASE64.encode(hash.as_ref())
}

#[cfg(test)]
#[path = "early_tests.rs"]
mod early_tests;
