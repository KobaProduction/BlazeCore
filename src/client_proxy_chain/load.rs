use super::TcpClientSetupResult;
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
    AsyncStream, AsyncWriteMessage,
};
use crate::control::{flows::FlowEntry, url_test::LoadLease};
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::num::{NonZeroU8, NonZeroUsize};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(super) type Reservations = Vec<Arc<LoadLease>>;

// Selection covers setup, including cancellation. Only the resulting logical
// stream keeps the reservation afterwards, even when its carrier is pooled.
struct Leased<T: ?Sized> {
    inner: Box<T>,
    _loads: Reservations,
}

pub(super) trait RetainLoad: Sized {
    fn retain_load(self, loads: &[Arc<LoadLease>]) -> Self;
}

impl RetainLoad for TcpClientSetupResult {
    fn retain_load(mut self, loads: &[Arc<LoadLease>]) -> Self {
        if !loads.is_empty() {
            self.client_stream = Box::new(Leased {
                inner: self.client_stream,
                _loads: loads.to_vec(),
            });
        }
        self
    }
}

impl RetainLoad for Box<dyn AsyncMessageStream> {
    fn retain_load(self, loads: &[Arc<LoadLease>]) -> Self {
        if loads.is_empty() {
            return self;
        }
        Box::new(Leased {
            inner: self,
            _loads: loads.to_vec(),
        })
    }
}

impl<T: ?Sized + AsyncPing + Unpin> AsyncPing for Leased<T> {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Pin::new(&mut *self.inner).poll_write_ping(cx)
    }
}

impl AsyncRead for Leased<dyn AsyncStream> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for Leased<dyn AsyncStream> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

impl AsyncStream for Leased<dyn AsyncStream> {
    fn proxy_destination(&self) -> Option<SocketAddr> {
        self.inner.as_ref().proxy_destination()
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.inner.as_ref().local_addr()
    }

    fn peer_addr(&self) -> Option<SocketAddr> {
        self.inner.as_ref().peer_addr()
    }

    fn tls_alpn(&self) -> Option<&[u8]> {
        self.inner.as_ref().tls_alpn()
    }

    fn tls_cipher_suite(&self) -> Option<rustls::SupportedCipherSuite> {
        self.inner.as_ref().tls_cipher_suite()
    }

    fn flow(&self) -> Option<&Arc<FlowEntry>> {
        self.inner.as_ref().flow()
    }

    #[cfg(target_os = "linux")]
    fn plain_tcp(&self) -> Option<&tokio::net::TcpStream> {
        self.inner.as_ref().plain_tcp()
    }

    fn preferred_write_size(&self) -> Option<NonZeroUsize> {
        self.inner.as_ref().preferred_write_size()
    }
}

impl AsyncReadMessage for Leased<dyn AsyncMessageStream> {
    fn read_message_eof_on_empty(&self) -> bool {
        self.inner.as_ref().read_message_eof_on_empty()
    }

    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_read_message(cx, buf)
    }
}

impl AsyncWriteMessage for Leased<dyn AsyncMessageStream> {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_write_message(cx, buf)
    }
}

impl AsyncFlushMessage for Leased<dyn AsyncMessageStream> {
    fn poll_flush_message(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush_message(cx)
    }
}

impl AsyncShutdownMessage for Leased<dyn AsyncMessageStream> {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown_message(cx)
    }
}

impl AsyncMessageStream for Leased<dyn AsyncMessageStream> {
    fn poll_udp_copy_with_hop_limit(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
        hop_limit: NonZeroU8,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_udp_copy_with_hop_limit(cx, bytes, hop_limit)
    }

    fn flow(&self) -> Option<&Arc<FlowEntry>> {
        self.inner.as_ref().flow()
    }

    fn waiting_for_next_datagram(&self) -> bool {
        self.inner.as_ref().waiting_for_next_datagram()
    }

    fn record_udp_profile_effect(&self) {
        self.inner.as_ref().record_udp_profile_effect()
    }
}
