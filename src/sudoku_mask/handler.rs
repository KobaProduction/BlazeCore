use std::{io, sync::Arc};

use async_trait::async_trait;

use crate::{
    address::ResolvedLocation,
    async_stream::{AsyncMessageStream, AsyncStream},
    resolver::Resolver,
    tcp::tcp_handler::{
        ClientTransport, TcpClientHandler, TcpClientSetupResult, TcpServerHandler,
        TcpServerSetupResult,
    },
};

use super::{Prepared, Role, stream::SudokuStream};

#[derive(Debug)]
pub(crate) struct ClientHandler {
    pub config: Arc<Prepared>,
    pub inner: Box<dyn TcpClientHandler>,
}

#[async_trait]
impl TcpClientHandler for ClientHandler {
    fn has_session_pool(&self) -> bool {
        self.inner.has_session_pool()
    }

    async fn connect_client_tcp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        let transport = transport.wrap(|stream| async move {
            Ok(SudokuStream::new(stream, self.config.clone(), Role::Client))
        });
        self.inner.connect_client_tcp(transport, target).await
    }

    async fn connect_client_udp(
        &self,
        transport: ClientTransport<'_>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        let transport = transport.wrap(|stream| async move {
            Ok(SudokuStream::new(stream, self.config.clone(), Role::Client))
        });
        self.inner.connect_client_udp(transport, target).await
    }

    async fn prepare_target(
        &self,
        target: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> io::Result<ResolvedLocation> {
        self.inner.prepare_target(target, resolver).await
    }

    fn validate_alpn(&self, alpn: Option<&[u8]>) -> io::Result<()> {
        self.inner.validate_alpn(alpn)
    }

    async fn try_reuse_tcp_stream(
        &self,
        target: &ResolvedLocation,
    ) -> io::Result<Option<TcpClientSetupResult>> {
        self.inner.try_reuse_tcp_stream(target).await
    }

    async fn setup_client_tcp_stream(
        &self,
        stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        self.inner
            .setup_client_tcp_stream(
                Box::new(SudokuStream::new(stream, self.config.clone(), Role::Client)),
                target,
            )
            .await
    }

    fn supports_udp_over_tcp(&self) -> bool {
        self.inner.supports_udp_over_tcp()
    }

    async fn setup_client_udp_bidirectional(
        &self,
        stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        self.inner
            .setup_client_udp_bidirectional(
                Box::new(SudokuStream::new(stream, self.config.clone(), Role::Client)),
                target,
            )
            .await
    }
}

#[derive(Debug)]
pub(crate) struct ServerHandler {
    pub config: Arc<Prepared>,
    pub inner: Box<dyn TcpServerHandler>,
}

#[async_trait]
impl TcpServerHandler for ServerHandler {
    async fn setup_server_stream(
        &self,
        stream: Box<dyn AsyncStream>,
    ) -> io::Result<TcpServerSetupResult> {
        let mut result = self
            .inner
            .setup_server_stream(Box::new(SudokuStream::new(
                stream,
                self.config.clone(),
                Role::Server,
            )))
            .await?;
        result.set_need_initial_flush(true);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use crate::{
        async_stream::{AsyncFlushMessage, test_streams::FlushGatedStream},
        client_proxy_selector::ClientProxySelector,
        h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT},
        resolver::NativeResolver,
        vless::vless_server_handler::{VlessSecurity, VlessTcpServerHandler},
    };

    use crate::{
        address::NetLocation,
        socks_handler::{SocksTcpClientHandler, SocksTcpServerHandler},
    };
    use tokio::io::DuplexStream;
    type Auth = Option<(String, String)>;
    type HandlerPair = (Box<dyn TcpClientHandler>, Box<dyn TcpServerHandler>);

    #[tokio::test]
    async fn socks_negotiation_flushes_through_client_and_server_masks() {
        for auth in [None, Some(("user".to_owned(), "pass".to_owned()))] {
            for layers in [1, 2] {
                let run = negotiate(auth.clone(), layers);
                tokio::time::timeout(std::time::Duration::from_secs(5), run)
                    .await
                    .unwrap_or_else(|_| {
                        panic!(
                            "SOCKS handshake stalled: auth={}, layers={layers}",
                            auth.is_some()
                        )
                    });
            }
        }
    }

    async fn negotiate(auth: Auth, layers: usize) {
        let target = NetLocation::from_str("127.0.0.1:443", None).unwrap();
        let (client, server) = layered_socks(auth, layers);
        let (client_io, server_io) = tokio::io::duplex(64);

        let connect = connect(&*client, client_io, target.clone());
        let accept = accept(&*server, server_io, target);
        tokio::join!(connect, accept);
    }
    fn layered_socks(auth: Auth, layers: usize) -> HandlerPair {
        let (mut client, mut server) = socks(auth);
        for layer in 0..layers {
            let config = super::super::tests::config(
                serde_json::json!({"password":format!("layer-{layer}")}),
            );
            client = Box::new(ClientHandler {
                config: config.clone(),
                inner: client,
            });
            server = Box::new(ServerHandler {
                config,
                inner: server,
            });
        }
        (client, server)
    }

    fn socks(auth: Auth) -> HandlerPair {
        let client: Box<dyn TcpClientHandler> =
            Box::new(SocksTcpClientHandler::new(auth.clone()).unwrap());
        let server: Box<dyn TcpServerHandler> = Box::new(SocksTcpServerHandler::new(
            auth,
            None,
            Arc::new(ClientProxySelector::new(vec![])),
            Arc::new(NativeResolver::new()),
            &crate::resources::test_support::new_scope(Default::default()),
        ));
        (client, server)
    }
    async fn connect(client: &dyn TcpClientHandler, client_io: DuplexStream, target: NetLocation) {
        let mut setup = client
            .setup_client_tcp_stream(Box::new(FlushGatedStream::new(client_io)), target.into())
            .await
            .unwrap();
        let mut tail = Vec::new();
        setup.client_stream.read_to_end(&mut tail).await.unwrap();
        assert!(tail.is_empty());
    }
    async fn accept(server: &dyn TcpServerHandler, server_io: DuplexStream, target: NetLocation) {
        let result = server
            .setup_server_stream(Box::new(FlushGatedStream::new(server_io)))
            .await
            .unwrap();
        let TcpServerSetupResult::TcpForward {
            remote_location,
            mut stream,
            connection_success_response,
            need_initial_flush,
            ..
        } = result.into_setup()
        else {
            panic!("expected TCP forwarding")
        };
        assert_eq!(remote_location, target);
        assert!(need_initial_flush);
        answer(&mut *stream, connection_success_response.unwrap().as_ref()).await;
    }
    async fn answer(stream: &mut dyn AsyncStream, response: &[u8]) {
        stream.write_all(response).await.unwrap();
        stream.flush().await.unwrap();
    }

    const USER_ID: &str = "b0e80a62-8a51-47f0-91f1-f0f7faf8d9d4";
    #[tokio::test]
    async fn forwarding_and_session_handoffs_flush_through_stacked_masks() {
        for (command, session) in [(1, false), (1, true), (2, false), (3, false)] {
            for layers in [1, 2] {
                let run = handoff(command, session, layers);
                tokio::time::timeout(std::time::Duration::from_secs(5), run)
                    .await
                    .unwrap_or_else(|_| {
                        panic!(
                            "handoff stalled: command={command}, session={session}, layers={layers}"
                        )
                    });
            }
        }
    }

    fn vless() -> Box<dyn TcpServerHandler> {
        Box::new(
            VlessTcpServerHandler::new(
                USER_ID,
                true,
                (
                    Arc::new(ClientProxySelector::new(vec![])),
                    Arc::new(NativeResolver::new()),
                ),
                None,
                VlessSecurity {
                    encryption: None,
                    vision: false,
                },
                &crate::resources::test_support::new_scope(Default::default()),
            )
            .unwrap(),
        )
    }
    async fn handoff(command: u8, session: bool, layers: usize) {
        let mut handler = vless();
        let config = super::super::tests::config(serde_json::json!({}));
        let (io, peer) = tokio::io::duplex(1);
        let mut peer: Box<dyn AsyncStream> = Box::new(FlushGatedStream::new(peer));
        for _ in 0..layers {
            handler = Box::new(ServerHandler {
                config: config.clone(),
                inner: handler,
            });
            peer = Box::new(SudokuStream::new(peer, config.clone(), Role::Client));
        }

        tokio::join!(
            serve(&*handler, io, command, session),
            request(peer, command, session)
        );
    }
    async fn serve(handler: &dyn TcpServerHandler, io: DuplexStream, command: u8, session: bool) {
        let result = handler
            .setup_server_stream(Box::new(FlushGatedStream::new(io)))
            .await
            .unwrap();
        finish_setup(result, command, session).await;
    }
    async fn finish_setup(result: TcpServerSetupResult, command: u8, session: bool) {
        match result {
            TcpServerSetupResult::TcpForward {
                mut stream,
                need_initial_flush,
                connection_success_response,
                ..
            } => {
                assert_eq!(command, 1);
                assert!(!session);
                assert!(need_initial_flush);
                answer(&mut *stream, connection_success_response.unwrap().as_ref()).await;
            }
            TcpServerSetupResult::Session(_) => assert!(session),
            other => flush_udp(other, command).await,
        }
    }

    async fn flush_udp(result: TcpServerSetupResult, command: u8) {
        let TcpServerSetupResult::FixedUdp {
            mut stream,
            need_initial_flush,
            ..
        } = result
        else {
            return flush_session_udp(result, command).await;
        };
        assert_eq!((command, need_initial_flush), (2, true));
        flush(&mut stream).await;
    }
    async fn flush_session_udp(result: TcpServerSetupResult, command: u8) {
        let TcpServerSetupResult::SessionBasedUdp {
            mut stream,
            need_initial_flush,
            ..
        } = result
        else {
            panic!("unexpected setup result");
        };
        assert_eq!((command, need_initial_flush), (3, true));
        flush(&mut stream).await;
    }

    async fn flush(stream: &mut (impl AsyncFlushMessage + Unpin)) {
        futures::future::poll_fn(|cx| Pin::new(&mut *stream).poll_flush_message(cx))
            .await
            .unwrap();
    }
    async fn request(mut peer: Box<dyn AsyncStream>, command: u8, session: bool) {
        let mut request = vec![0];
        request.extend_from_slice(&crate::uuid_util::parse_uuid(USER_ID).unwrap());
        request.extend_from_slice(&[0, command]);
        if session {
            request.extend_from_slice(&MUX_DESTINATION_PORT.to_be_bytes());
            request.extend_from_slice(&[2, MUX_DESTINATION_HOST.len() as u8]);
            request.extend_from_slice(MUX_DESTINATION_HOST.as_bytes());
        } else if command != 3 {
            request.extend_from_slice(&[1, 187, 1, 127, 0, 0, 1]);
        }
        peer.write_all(&request).await.unwrap();
        peer.flush().await.unwrap();
        // Drain framing bytes too, so the one-byte transport can finish flushing.
        let mut response = Vec::new();
        peer.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, [0, 0]);
    }
}
