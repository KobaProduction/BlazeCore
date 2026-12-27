use super::*;

type FailureResponse = fn(io::ErrorKind) -> Vec<u8>;

async fn failed_tcp_ingress(
    stream: Box<dyn AsyncStream>,
    response: Option<FailureResponse>,
    kind: io::ErrorKind,
) {
    let selector = crate::tcp::ingress::tests::failure_selector(false, Some(kind));
    let resolver: Arc<dyn crate::resolver::Resolver> =
        Arc::new(crate::resolver::NativeResolver::new());
    let service = crate::tcp::ingress::IngressCapability::from(selector).bind(resolver);
    let request = crate::tcp::ingress::raw::Request {
        target: NetLocation::from_str(crate::tcp::ingress::tests::TARGET, None).unwrap(),
        source: None,
        prefix: Vec::new(),
        success: None,
        failure: response,
        need_flush: false,
        timeout: Duration::from_secs(60),
    };
    assert!(
        crate::tcp::ingress::raw::setup(&service, stream, request)
            .await
            .is_err()
    );
}

#[tokio::test(start_paused = true)]
async fn failure_reply_write_and_flush_stalls_are_bounded() {
    for capacity in [8, 1024] {
        let (inner, _peer) = tokio::io::duplex(capacity);
        let flushes = Arc::new(AtomicUsize::new(0));
        let stream: Box<dyn AsyncStream> = Box::new(FlushStream {
            inner,
            stalled: true,
            flushes: flushes.clone(),
        });
        let start = tokio::time::Instant::now();
        timeout(
            crate::util::SHUTDOWN_TIMEOUT * 2,
            failed_tcp_ingress(stream, Some(|_| vec![0; 64]), io::ErrorKind::TimedOut),
        )
        .await
        .expect("failure reply stalled beyond its cleanup deadline");
        assert_eq!(start.elapsed(), crate::util::SHUTDOWN_TIMEOUT);
        assert_eq!(flushes.load(Ordering::Relaxed) > 0, capacity >= 64);
    }
}

#[tokio::test(start_paused = true)]
async fn failure_reply_and_shutdown_share_the_cleanup_deadline() {
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let stream: Box<dyn AsyncStream> = Box::new(CleanupStream {
        events: events.clone(),
        failure: Some(CleanupFailure::PendingShutdown),
        accepted: 0,
        flush_delay: Some(Box::pin(tokio::time::sleep(Duration::from_secs(2)))),
    });
    let start = tokio::time::Instant::now();
    timeout(
        crate::util::SHUTDOWN_TIMEOUT * 2,
        failed_tcp_ingress(stream, Some(|_| vec![0; 64]), io::ErrorKind::TimedOut),
    )
    .await
    .expect("shutdown stalled beyond the shared cleanup deadline");
    assert_eq!(start.elapsed(), crate::util::SHUTDOWN_TIMEOUT);
    verify_events(&events.lock().unwrap());
}
fn verify_events(events: &[&str]) {
    assert_eq!(&events[..2], &["write", "flush"]);
    assert!(events[2..].iter().all(|event| *event == "shutdown"));
    assert!(events.len() > 2, "shutdown was never reached");
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CleanupFailure {
    PartialWrite,
    WriteZero,
    Flush,
    Shutdown,
    PendingShutdown,
}

struct CleanupStream {
    events: Arc<std::sync::Mutex<Vec<&'static str>>>,
    failure: Option<CleanupFailure>,
    accepted: usize,
    flush_delay: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl tokio::io::AsyncRead for CleanupStream {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        unreachable!("cleanup must not read")
    }
}

impl tokio::io::AsyncWrite for CleanupStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.events.lock().unwrap().push("write");
        if self.failure == Some(CleanupFailure::PartialWrite) && self.accepted > 0 {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if self.failure == Some(CleanupFailure::WriteZero) {
            return Poll::Ready(Ok(0));
        }
        let length = if self.failure == Some(CleanupFailure::PartialWrite) {
            buf.len().min(2)
        } else {
            buf.len()
        };
        self.accepted += length;
        Poll::Ready(Ok(length))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        use std::future::Future;
        if let Some(delay) = &mut self.flush_delay {
            std::task::ready!(delay.as_mut().poll(cx));
        }
        self.events.lock().unwrap().push("flush");
        Poll::Ready(if self.failure == Some(CleanupFailure::Flush) {
            Err(io::ErrorKind::ConnectionReset.into())
        } else {
            Ok(())
        })
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.events.lock().unwrap().push("shutdown");
        match self.failure {
            Some(CleanupFailure::Shutdown) => Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            Some(CleanupFailure::PendingShutdown) => Poll::Pending,
            _ => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncPing for CleanupStream {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        unreachable!("cleanup must not ping")
    }
}

impl AsyncStream for CleanupStream {}

#[tokio::test]
async fn failure_reply_errors_preserve_cleanup_order() {
    use CleanupFailure::*;
    for (failure, respond, expected) in [
        (None, true, vec!["write", "flush", "shutdown"]),
        (Some(PartialWrite), true, vec!["write", "write", "shutdown"]),
        (Some(WriteZero), true, vec!["write", "shutdown"]),
        (Some(Flush), true, vec!["write", "flush", "shutdown"]),
        (Some(Shutdown), true, vec!["write", "flush", "shutdown"]),
        (None, false, vec!["shutdown"]),
    ] {
        check_order(failure, respond, expected).await;
    }
}
async fn check_order(failure: Option<CleanupFailure>, respond: bool, expected: Vec<&str>) {
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let stream: Box<dyn AsyncStream> = Box::new(CleanupStream {
        events: events.clone(),
        failure,
        accepted: 0,
        flush_delay: None,
    });
    let response = respond.then_some((|_| vec![42; 8]) as fn(io::ErrorKind) -> Vec<u8>);
    failed_tcp_ingress(stream, response, io::ErrorKind::ConnectionRefused).await;
    assert_eq!(
        *events.lock().unwrap(),
        expected,
        "failure={failure:?}, respond={respond}"
    );
}
