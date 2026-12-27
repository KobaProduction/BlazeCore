use super::*;
use crate::async_stream::AsyncPing;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

#[cfg(target_os = "linux")]
#[test]
fn handoff_requires_empty_open_buffers_without_flush_or_ping_debt() {
    let mut buffer = CopyBuffer::new(16, true);
    assert!(!buffer.can_handoff());
    buffer.need_flush = false;
    assert!(buffer.can_handoff());
    buffer.cache_length = 1;
    assert!(!buffer.can_handoff());
    buffer.cache_length = 0;
    buffer.need_write_ping = true;
    assert!(!buffer.can_handoff());
    buffer.need_write_ping = false;
    buffer.read_done = true;
    assert!(!buffer.can_handoff());
}

#[cfg(target_os = "linux")]
mod handoff;
#[cfg(target_os = "linux")]
#[tokio::test]
async fn final_write_pause_hands_idle_tcp_copy_to_splice() {
    handoff::idle().await;
}

#[derive(Default)]
pub(crate) struct Capture {
    pub(crate) data: Vec<u8>,
    pub(crate) first_write_offer: Vec<u8>,
    pub(crate) bytes_before_shutdown: usize,
    writes: Vec<usize>,
    flushes: usize,
    write_release: Option<tokio::sync::oneshot::Receiver<()>>,
    flush_release: Option<tokio::sync::oneshot::Receiver<()>>,
}

#[derive(Default)]
struct MemoryStream {
    input: std::io::Cursor<Vec<u8>>,
    output: Arc<Mutex<Capture>>,
    block_flush: bool,
    pending_at_eof: bool,
    write_limit: Option<usize>,
    write_flush_release: Option<tokio::sync::oneshot::Receiver<()>>,
}

impl AsyncRead for MemoryStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pending_at_eof && self.input.position() as usize == self.input.get_ref().len() {
            return Poll::Pending;
        }
        Pin::new(&mut self.input).poll_read(cx, buf)
    }
}

impl AsyncWrite for MemoryStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let already_written = !self.output.lock().unwrap().data.is_empty();
        if already_written && let Some(release) = &mut self.write_flush_release {
            ready!(Pin::new(release).poll(cx)).unwrap();
            self.write_flush_release = None;
        }
        let mut output = self.output.lock().unwrap();
        if already_written && let Some(release) = &mut output.write_release {
            ready!(Pin::new(release).poll(cx)).unwrap();
            output.write_release = None;
        }
        if output.first_write_offer.is_empty() {
            output.first_write_offer.extend_from_slice(data);
        }
        let data = &data[..data.len().min(self.write_limit.unwrap_or(usize::MAX))];
        output.data.extend_from_slice(data);
        output.writes.push(data.len());
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(release) = &mut self.write_flush_release {
            ready!(Pin::new(release).poll(cx)).unwrap();
            self.write_flush_release = None;
        }
        if self.block_flush {
            return Poll::Pending;
        }
        let mut output = self.output.lock().unwrap();
        if let Some(release) = &mut output.flush_release {
            ready!(Pin::new(release).poll(cx)).unwrap();
            output.flush_release = None;
        }
        output.flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncPing for MemoryStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for MemoryStream {}

struct WakeCount(AtomicUsize);

impl std::task::Wake for WakeCount {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

pub(crate) fn quota_test_payload() -> Vec<u8> {
    let quota = MAX_COPY_BYTES_PER_POLL;
    let payload: Vec<u8> = (0..2 * quota + 37)
        .map(|i| (i ^ (i >> 8) ^ (i >> 16)) as u8)
        .collect();
    assert!(payload[..quota] != payload[quota..2 * quota]);
    payload
}

mod pressure;
pub(crate) use pressure::copy_response_with_flush_pressure;

mod flush;
#[tokio::test]
async fn ready_copy_batches_flushes_and_yields_at_a_byte_quota() {
    flush::quota().await;
}
#[tokio::test]
async fn write_pressure_resumes_after_a_pending_flush_wakes() {
    flush::pressure().await;
}
#[test]
fn initial_and_pending_flushes_are_write_barriers() {
    flush::barriers();
}

#[test]
fn sparse_input_is_flushed_without_waiting_for_a_full_batch() {
    let mut reader = MemoryStream {
        input: std::io::Cursor::new(b"interactive".to_vec()),
        pending_at_eof: true,
        ..Default::default()
    };
    let mut writer = MemoryStream::default();
    let mut buffer = CopyBuffer::new(DEFAULT_BUF_SIZE, false);
    let mut cx = Context::from_waker(futures::task::noop_waker_ref());
    assert!(
        buffer
            .poll_copy(&mut cx, Pin::new(&mut reader), Pin::new(&mut writer))
            .is_pending()
    );
    let output = writer.output.lock().unwrap();
    assert_eq!(output.data, b"interactive");
    assert_eq!(output.flushes, 1);
}

mod legacy;
#[tokio::test]
async fn legacy_shadowsocks_copy_avoids_one_byte_records() {
    legacy::records().await;
}

struct StalledShutdown;

impl AsyncRead for StalledShutdown {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for StalledShutdown {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncPing for StalledShutdown {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for StalledShutdown {}

#[tokio::test(start_paused = true)]
async fn stalled_shutdown_and_error_cleanup_have_deadlines() {
    let start = tokio::time::Instant::now();
    let error = copy_bidirectional(&mut StalledShutdown, &mut StalledShutdown, false, false)
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(start.elapsed(), crate::util::SHUTDOWN_TIMEOUT);
    let start = tokio::time::Instant::now();
    crate::util::shutdown_stream(&mut StalledShutdown).await;
    assert_eq!(start.elapsed(), crate::util::SHUTDOWN_TIMEOUT);
}

#[tokio::test(start_paused = true)]
async fn half_close_does_not_limit_response_lifetime() {
    let (mut client, mut downstream) = tokio::io::duplex(64);
    let (mut upstream, mut server) = tokio::io::duplex(64);
    let copy = tokio::spawn(async move {
        copy_bidirectional(&mut downstream, &mut upstream, false, false).await
    });
    client.write_all(b"request").await.unwrap();
    client.shutdown().await.unwrap();
    let mut request = Vec::new();
    server.read_to_end(&mut request).await.unwrap();
    assert_eq!(request, b"request");
    tokio::time::advance(std::time::Duration::from_secs(300)).await;
    assert!(!copy.is_finished());
    server.write_all(b"response").await.unwrap();
    server.shutdown().await.unwrap();
    let mut response = Vec::new();
    client.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"response");
    copy.await.unwrap().unwrap();
}
