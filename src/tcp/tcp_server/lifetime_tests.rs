use super::*;
use async_trait::async_trait;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use tokio::io::ReadBuf;

use crate::address::NetLocation;
use crate::async_stream::{
    AsyncFlushMessage, AsyncPing, AsyncReadMessage, AsyncShutdownMessage, AsyncWriteMessage,
};
use crate::client_proxy_chain::{ClientChainGroup, ClientProxyChain, InitialHopEntry};
use crate::client_proxy_selector::{ClientProxySelector, ConnectAction, ConnectRule};
use crate::routing::ingress::fixed::FixedUdpIngress;
use crate::tcp::socket_connector::SocketConnector;

mod binding;
mod buffered_udp;
mod cleanup;
#[path = "lifetime_tests/outbound_network.rs"]
mod outbound_network;
mod relay;
mod sniff;
mod socks;
mod udp;

type Forwarding = tokio_util::task::AbortOnDropHandle<io::Result<()>>;
fn resources() -> Arc<ResourceScope> {
    crate::resources::test_support::new_scope(Default::default())
}
fn spawn_stream(
    resources: Arc<ResourceScope>,
    handler: Arc<dyn TcpServerHandler>,
    resolver: Arc<dyn Resolver>,
) -> (tokio::io::DuplexStream, Forwarding) {
    spawn_with_capacity(resources, handler, resolver, 8192)
}
fn spawn_with_capacity(
    resources: Arc<ResourceScope>,
    handler: Arc<dyn TcpServerHandler>,
    resolver: Arc<dyn Resolver>,
    capacity: usize,
) -> (tokio::io::DuplexStream, Forwarding) {
    let (server, peer) = tokio::io::duplex(capacity);
    let task = tokio::spawn(process_test_stream(resources, server, handler, resolver));
    (peer, tokio_util::task::AbortOnDropHandle::new(task))
}
impl AsyncPing for tokio::io::BufStream<Box<dyn AsyncStream>> {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}
impl AsyncStream for tokio::io::BufStream<Box<dyn AsyncStream>> {}

#[derive(Debug)]
struct FlushStream {
    inner: tokio::io::DuplexStream,
    stalled: bool,
    flushes: Arc<AtomicUsize>,
}

impl tokio::io::AsyncRead for FlushStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for FlushStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.flushes.fetch_add(1, Ordering::Relaxed);
        if self.stalled {
            Poll::Pending
        } else {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncPing for FlushStream {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}
impl AsyncStream for FlushStream {}
#[derive(Debug)]
struct PendingResolver;

impl Resolver for PendingResolver {
    fn resolve_location(
        &self,
        _: &NetLocation,
    ) -> Pin<Box<dyn std::future::Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
        Box::pin(std::future::pending())
    }
}

#[derive(Debug)]
struct SessionHandler(Arc<()>);

#[async_trait]
impl TcpServerHandler for SessionHandler {
    async fn setup_server_stream(
        &self,
        stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        let owned = self.0.clone();
        Ok(TcpServerSetupResult::Session(Box::pin(async move {
            let _owned = owned;
            let _stream = stream;
            std::future::pending::<()>().await;
        })))
    }
}

#[tokio::test(start_paused = true)]
async fn session_outlives_setup_deadline_but_not_its_owner() {
    let resources = resources();
    let marker = Arc::new(());
    let handler = Arc::new(SessionHandler(marker.clone()));
    let (stream, _peer) = tokio::io::duplex(64);
    let task = tokio::spawn(process_test_stream(
        resources.clone(),
        stream,
        handler,
        Arc::new(crate::resolver::NativeResolver),
    ));
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(600)).await;
    assert!(!task.is_finished());
    assert_eq!(Arc::strong_count(&marker), 2);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(Arc::strong_count(&marker), 1);
}

async fn process_test_stream<AS: AsyncStream + 'static>(
    resources: Arc<crate::resources::ResourceScope>,
    stream: AS,
    handler: Arc<dyn TcpServerHandler>,
    resolver: Arc<dyn Resolver>,
) -> io::Result<()> {
    process_stream(stream, handler, resolver, &resources).await
}

fn flush_stream(capacity: usize) -> (FlushStream, tokio::io::DuplexStream, Arc<AtomicUsize>) {
    let (inner, peer) = tokio::io::duplex(capacity);
    let flushes = Arc::new(AtomicUsize::new(0));
    let stream = FlushStream {
        inner,
        stalled: false,
        flushes: flushes.clone(),
    };
    (stream, peer, flushes)
}
