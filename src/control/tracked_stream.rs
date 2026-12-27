use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_util::sync::WaitForCancellationFutureOwned;

use super::flows::{FlowEntry, FlowGuard};
use crate::async_stream::*;

pub struct TrackedStream {
    inner: Box<dyn AsyncStream>,
    guard: FlowGuard,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl TrackedStream {
    pub fn new(inner: Box<dyn AsyncStream>, guard: FlowGuard) -> Self {
        let cancelled = Box::pin(guard.entry.cancel.clone().cancelled_owned());
        Self {
            inner,
            guard,
            cancelled,
        }
    }

    fn check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.cancelled.as_mut().poll(cx).is_ready() {
            Err(cancelled())
        } else {
            Ok(())
        }
    }
}

pub fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "flow cancelled")
}

pub async fn wait_cancel(flow: Option<&FlowEntry>) {
    match flow {
        Some(flow) => flow.cancel.cancelled().await,
        None => std::future::pending().await,
    }
}

pub async fn during_flow<T>(
    flow: Option<&FlowEntry>,
    future: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    tokio::select! {
        biased;
        _ = wait_cancel(flow) => Err(cancelled()),
        _result = future => _result,
    }
}

pub async fn finish_shutdown(
    a: Option<&FlowEntry>,
    b: Option<&FlowEntry>,
    shutdown: impl Future<Output = ()>,
) {
    tokio::pin!(shutdown);
    let cancelled = async {
        tokio::select! {
            _ = wait_cancel(a) => {},
            _ = wait_cancel(b) => {},
        }
    };
    tokio::select! {
        _ = &mut shutdown => {},
        _ = cancelled => {
            // Protocol FINs can flush queued data; cancellation cannot wait for backpressure.
            let _ = tokio::time::timeout(std::time::Duration::from_millis(250), shutdown).await;
        }
    }
}

pub async fn during_flows<T>(
    a: Option<&FlowEntry>,
    b: Option<&FlowEntry>,
    future: impl Future<Output = io::Result<T>>,
) -> io::Result<T> {
    if a.is_none() && b.is_none() {
        return future.await;
    }
    // Unlike setup writes, relay completion and cancellation retain unbiased tie-breaking.
    tokio::select! {
        _result = future => _result,
        _ = wait_cancel(a) => Err(cancelled()),
        _ = wait_cancel(b) => Err(cancelled()),
    }
}

impl AsyncRead for TrackedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check(cx)?;
        let before = buf.filled().len();
        let result = Pin::new(&mut *self.inner).poll_read(cx, buf);
        self.guard
            .entry
            .counters
            .download(buf.filled().len() - before);
        result
    }
}

impl AsyncWrite for TrackedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check(cx)?;
        let result = Pin::new(&mut *self.inner).poll_write(cx, bytes);
        if let Poll::Ready(Ok(count)) = result {
            self.guard.entry.counters.upload(count);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut *self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The forwarding owner still allows a bounded FIN after cancellation.
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

impl AsyncPing for TrackedStream {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }
    fn poll_write_ping(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        self.check(cx)?;
        Pin::new(&mut *self.inner).poll_write_ping(cx)
    }
}

impl AsyncStream for TrackedStream {
    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.local_addr()
    }
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.peer_addr()
    }
    fn flow(&self) -> Option<&Arc<FlowEntry>> {
        Some(&self.guard.entry)
    }
    #[cfg(target_os = "linux")]
    fn plain_tcp(&self) -> Option<&tokio::net::TcpStream> {
        self.inner.plain_tcp()
    }
    fn preferred_write_size(&self) -> Option<std::num::NonZeroUsize> {
        self.inner.preferred_write_size()
    }
}

pub struct TrackedMessageStream {
    inner: Box<dyn AsyncMessageStream>,
    guard: FlowGuard,
    cancelled: Pin<Box<WaitForCancellationFutureOwned>>,
}

impl TrackedMessageStream {
    pub fn new(inner: Box<dyn AsyncMessageStream>, guard: FlowGuard) -> Self {
        let cancelled = Box::pin(guard.entry.cancel.clone().cancelled_owned());
        Self {
            inner,
            guard,
            cancelled,
        }
    }
    fn check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.cancelled.as_mut().poll(cx).is_ready() {
            Err(cancelled())
        } else {
            Ok(())
        }
    }
}

impl AsyncReadMessage for TrackedMessageStream {
    fn read_message_eof_on_empty(&self) -> bool {
        self.inner.read_message_eof_on_empty()
    }
    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check(cx)?;
        let before = buf.filled().len();
        let result = Pin::new(&mut *self.inner).poll_read_message(cx, buf);
        self.guard
            .entry
            .counters
            .download(buf.filled().len() - before);
        result
    }
}

impl AsyncWriteMessage for TrackedMessageStream {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<()>> {
        self.check(cx)?;
        let result = Pin::new(&mut *self.inner).poll_write_message(cx, bytes);
        if let Poll::Ready(Ok(())) = result {
            self.guard.entry.counters.upload(bytes.len());
        }
        result
    }
}

impl AsyncFlushMessage for TrackedMessageStream {
    fn poll_flush_message(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.check(cx)?;
        Pin::new(&mut *self.inner).poll_flush_message(cx)
    }
}

impl AsyncShutdownMessage for TrackedMessageStream {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown_message(cx)
    }
}

impl AsyncPing for TrackedMessageStream {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }
    fn poll_write_ping(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        self.check(cx)?;
        Pin::new(&mut *self.inner).poll_write_ping(cx)
    }
}

impl AsyncMessageStream for TrackedMessageStream {
    fn poll_udp_copy_with_hop_limit(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
        hop_limit: std::num::NonZeroU8,
    ) -> Poll<io::Result<()>> {
        self.check(cx)?;
        let result = Pin::new(&mut *self.inner).poll_udp_copy_with_hop_limit(cx, bytes, hop_limit);
        if let Poll::Ready(Ok(())) = result {
            self.guard.entry.counters.upload(bytes.len());
        }
        result
    }

    fn flow(&self) -> Option<&Arc<FlowEntry>> {
        Some(&self.guard.entry)
    }
}

#[cfg(test)]
mod tests;
