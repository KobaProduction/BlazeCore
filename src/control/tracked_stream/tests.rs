use super::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct StalledShutdown;
impl AsyncRead for StalledShutdown {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}
impl AsyncWrite for StalledShutdown {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Pending
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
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
async fn tcp_shutdown_observes_cancellation_before_and_during_cleanup() {
    use futures::FutureExt;
    for cancel_before in [true, false] {
        let guard = super::super::flows::test_guard();
        let entry = guard.entry.clone();
        let mut outbound = TrackedStream::new(Box::new(StalledShutdown), guard);
        let mut inbound = StalledShutdown;
        if cancel_before {
            entry.cancel.cancel();
        }
        let cleanup = crate::util::shutdown_stream_pair(&mut inbound, &mut outbound);
        tokio::pin!(cleanup);
        assert!(cleanup.as_mut().now_or_never().is_none());
        if !cancel_before {
            tokio::time::advance(Duration::from_secs(1)).await;
            entry.cancel.cancel();
        }
        let start = tokio::time::Instant::now();
        cleanup.await;
        assert_eq!(start.elapsed(), Duration::from_millis(250));
    }
}

#[tokio::test(start_paused = true)]
async fn cancellation_interrupts_initial_inbound_writes() {
    use futures::FutureExt;
    let guard = super::super::flows::test_guard();
    let mut inbound = StalledShutdown;
    let setup = during_flow(Some(&guard.entry), inbound.write_all(b"early data"));
    tokio::pin!(setup);
    assert!(setup.as_mut().now_or_never().is_none());
    guard.entry.cancel.cancel();
    let start = tokio::time::Instant::now();
    assert_eq!(
        setup.await.unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
    assert_eq!(start.elapsed(), Duration::ZERO);
}

struct BackpressuredMessages {
    payload: Option<Vec<u8>>,
    blocked: Arc<tokio::sync::Notify>,
    fail_read: bool,
}
impl AsyncReadMessage for BackpressuredMessages {
    fn poll_read_message(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.fail_read {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        match self.payload.take() {
            Some(payload) => {
                buf.put_slice(&payload);
                Poll::Ready(Ok(()))
            }
            None => Poll::Pending,
        }
    }
}
impl AsyncWriteMessage for BackpressuredMessages {
    fn poll_write_message(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &[u8],
    ) -> Poll<io::Result<()>> {
        self.blocked.notify_one();
        Poll::Pending
    }
}
impl AsyncFlushMessage for BackpressuredMessages {
    fn poll_flush_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl AsyncShutdownMessage for BackpressuredMessages {
    fn poll_shutdown_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.blocked.notify_one();
        Poll::Pending
    }
}
impl AsyncPing for BackpressuredMessages {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}
impl AsyncMessageStream for BackpressuredMessages {}

fn relay_udp(
    guard: FlowGuard,
    blocked: &Arc<tokio::sync::Notify>,
    payload: Option<Vec<u8>>,
    fail_read: bool,
) -> tokio::task::JoinHandle<io::Result<()>> {
    let inbound = Box::new(BackpressuredMessages {
        payload: None,
        blocked: blocked.clone(),
        fail_read,
    });
    let peer = BackpressuredMessages {
        payload,
        blocked: blocked.clone(),
        fail_read: false,
    };
    let outbound = Box::new(TrackedMessageStream::new(Box::new(peer), guard));
    tokio::spawn(crate::tcp::tcp_server::run_udp_copy(
        inbound, outbound, false,
    ))
}
#[tokio::test]
async fn fixed_udp_cancellation_interrupts_a_blocked_inbound_writer() {
    let guard = super::super::flows::test_guard();
    let entry = guard.entry.clone();
    let blocked = Arc::new(tokio::sync::Notify::new());
    let relay = relay_udp(guard, &blocked, Some(b"payload".to_vec()), false);
    tokio::time::timeout(Duration::from_secs(1), blocked.notified())
        .await
        .unwrap();
    assert_eq!(entry.counters.totals(), (0, 7));
    entry.cancel.cancel();
    let error = tokio::time::timeout(Duration::from_secs(1), relay)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
}

#[tokio::test]
async fn fixed_udp_cancellation_interrupts_shutdown_already_in_progress() {
    let guard = super::super::flows::test_guard();
    let entry = guard.entry.clone();
    let shutdown_started = Arc::new(tokio::sync::Notify::new());
    let relay = relay_udp(guard, &shutdown_started, None, true);
    tokio::time::timeout(Duration::from_secs(1), shutdown_started.notified())
        .await
        .unwrap();
    entry.cancel.cancel();
    let error = tokio::time::timeout(Duration::from_secs(1), relay)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionReset);
}

#[tokio::test]
async fn buffered_counts_partial_io_and_wakes_idle_cancellation() {
    let guard = super::super::flows::test_guard();
    let entry = guard.entry.clone();
    let (outbound, mut remote) = tokio::io::duplex(4);
    let mut tracked = TrackedStream::new(Box::new(outbound), guard);
    let (mut inbound, mut client) = tokio::io::duplex(4);
    let relay = tokio::spawn(async move {
        crate::copy_bidirectional::copy_bidirectional(&mut inbound, &mut tracked, false, false)
            .await
    });
    let exchange = buffered_exchange(&mut client, &mut remote);
    tokio::time::timeout(Duration::from_secs(2), exchange)
        .await
        .unwrap();
    assert_eq!(entry.counters.totals(), (14, 13));
    assert_cancelled(&entry, relay).await;
}
async fn assert_cancelled(entry: &FlowEntry, relay: tokio::task::JoinHandle<io::Result<()>>) {
    entry.cancel.cancel();
    let error = tokio::time::timeout(Duration::from_secs(1), relay)
        .await
        .unwrap()
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
}
async fn buffered_exchange(
    client: &mut tokio::io::DuplexStream,
    remote: &mut tokio::io::DuplexStream,
) {
    let send = async {
        client.write_all(b"upload-payload").await.unwrap();
    };
    let receive = async {
        let mut bytes = [0; 14];
        remote.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"upload-payload");
    };
    tokio::join!(send, receive);
    let send = async {
        remote.write_all(b"reply-payload").await.unwrap();
    };
    let receive = async {
        let mut bytes = [0; 13];
        client.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"reply-payload");
    };
    tokio::join!(send, receive);
}
#[cfg(target_os = "linux")]
async fn pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (client, accepted) = tokio::join!(
        tokio::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)),
        listener.accept()
    );
    (client.unwrap(), accepted.unwrap().0)
}
#[cfg(target_os = "linux")]
#[tokio::test]
async fn raw_splice_keeps_live_payload_counts_and_cancellation() {
    crate::splice::TEST_SPLICED_BYTES.set(0);

    let (mut client, mut inbound) = pair().await;
    let (outbound, mut remote) = pair().await;
    let guard = super::super::flows::test_guard();
    let entry = guard.entry.clone();
    let mut tracked = TrackedStream::new(Box::new(outbound), guard);
    assert!(tracked.plain_tcp().is_some());
    let relay = tokio::spawn(async move {
        crate::copy_bidirectional::copy_bidirectional(&mut inbound, &mut tracked, false, false)
            .await
    });
    let payload = vec![37; 1024 * 1024];
    let exchange = splice_exchange(&mut client, &mut remote, &payload);
    tokio::time::timeout(Duration::from_secs(5), exchange)
        .await
        .unwrap();
    assert_eq!(entry.counters.totals(), (payload.len() as u64, 5));
    assert!(crate::splice::TEST_SPLICED_BYTES.get() > 0);
    assert_cancelled(&entry, relay).await;
}
#[cfg(target_os = "linux")]
async fn splice_exchange(
    client: &mut tokio::net::TcpStream,
    remote: &mut tokio::net::TcpStream,
    payload: &[u8],
) {
    let send = async {
        client.write_all(payload).await.unwrap();
    };
    let receive = async {
        let mut bytes = vec![0; payload.len()];
        remote.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, payload);
    };
    tokio::join!(send, receive);
    remote.write_all(b"reply").await.unwrap();
    let mut reply = [0; 5];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"reply");
}
