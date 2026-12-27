use super::*;
use crate::resources::Budget;
use tokio::io::AsyncReadExt;

#[tokio::test]
async fn h2_download_count_fits_platform_semaphore_bounds() {
    let (client, peer) = tokio::io::duplex(4096);
    let tasks = Tasks::new();
    tasks.spawn(async move {
        let mut connection = h2::server::handshake(peer).await.unwrap();
        while connection.accept().await.is_some() {}
    });
    let carrier = Carrier::tcp_with_windows(Box::new(client), XhttpVersion::H2, 8192, (1, 1 << 30))
        .await
        .unwrap();
    let Sender::H2 { downloads, .. } = &carrier.sender else {
        unreachable!()
    };
    assert_eq!(
        downloads.available_permits(),
        (1 << 30).min(tokio::sync::Semaphore::MAX_PERMITS)
    );
}

mod frames;
mod reset;
type Requests = tokio::sync::mpsc::UnboundedReceiver<(
    Request<h2::RecvStream>,
    h2::server::SendResponse<Bytes>,
)>;
struct CheckCredit {
    flow: h2::FlowControl,
    remaining: Arc<std::sync::atomic::AtomicUsize>,
}
impl Drop for CheckCredit {
    fn drop(&mut self) {
        self.remaining
            .store(self.flow.used_capacity(), Ordering::SeqCst);
    }
}
#[tokio::test]
async fn h2_receive_guard_returns_polled_and_queued_credit_before_admission() {
    tokio::time::timeout(Duration::from_secs(5), credit())
        .await
        .unwrap();
}
async fn credit() {
    let (client, peer) = tokio::io::duplex(4096);
    let tasks = Tasks::new();
    tasks.spawn(send_frames(peer));
    let (mut sender, connection) = h2::client::handshake(client).await.unwrap();
    tasks.spawn(async move {
        let _ = connection.await;
    });
    let (response, _upload) = sender
        .send_request(Request::get("http://localhost/").body(()).unwrap(), false)
        .unwrap();
    let mut stream = response.await.unwrap().into_body();
    let data = stream.data().await.unwrap().unwrap();
    assert_eq!(data.as_ref(), b"polled");
    while stream.flow_control().used_capacity() < 12 {
        tokio::task::yield_now().await;
    }
    drop_guard(stream, data.len());
}
async fn send_frames(peer: tokio::io::DuplexStream) {
    let mut connection = h2::server::handshake(peer).await.unwrap();
    let mut streams = Vec::new();
    while let Some(Ok((request, mut respond))) = connection.accept().await {
        let mut send = respond.send_response(Response::new(()), false).unwrap();
        send.send_data(Bytes::from_static(b"polled"), false)
            .unwrap();
        send.send_data(Bytes::from_static(b"queued"), false)
            .unwrap();
        streams.push((request, send));
    }
}
fn drop_guard(mut stream: h2::RecvStream, in_flight: usize) {
    let remaining = Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX));
    let guard = ReceiveGuard::new(CheckCredit {
        flow: stream.flow_control().clone(),
        remaining: remaining.clone(),
    });
    // Live upload and flow-control handles prevent last-reference cleanup.
    drop(H2Body {
        stream,
        in_flight,
        _guard: Some(guard),
    });
    assert_eq!(remaining.load(Ordering::SeqCst), 0);
}
#[tokio::test]
async fn h2_readiness_and_established_receive_preserve_transport_causes() {
    use crate::http2::transport::tests::cases;
    tokio::time::timeout(Duration::from_secs(5), async {
        for ready in [false, true] {
            for (make_error, local) in cases() {
                let error = transport_error(ready, make_error).await;
                assert_eq!(
                    crate::clash_api::probes::local_failure(&error),
                    local,
                    "ready={ready}: {error:?}"
                );
            }
        }
    })
    .await
    .unwrap();
}
async fn transport_error(ready: bool, make_error: fn() -> io::Error) -> io::Error {
    use crate::http2::transport::tests::peer;
    let (client, fault, mut sends, driver) = peer(make_error);
    if !ready {
        fault.inject();
    }
    let result = Carrier::tcp(Box::new(client), XhttpVersion::H2, 8192).await;
    let error = if ready {
        read_error(result.unwrap(), fault, &mut sends).await
    } else {
        result.err().expect("readiness PING must fail")
    };
    driver.abort();
    let _ = driver.await;
    error
}
async fn read_error(
    carrier: Arc<Carrier>,
    fault: crate::http2::transport::tests::Fault,
    sends: &mut tokio::sync::mpsc::UnboundedReceiver<h2::SendStream<Bytes>>,
) -> io::Error {
    let tasks = Tasks::new();
    let memory = Memory::new(Arc::new(Budget::new(Some(16384))), Some(16384));
    let request = Request::get("http://example.com/")
        .body(Body::Empty)
        .unwrap();
    let mut response = carrier
        .request(request, memory, &tasks, Duration::from_secs(1))
        .await
        .unwrap()
        .into_body();
    let _send = sends.recv().await.unwrap();
    assert_eq!(response.read_u8().await.unwrap(), b'x');
    fault.inject();
    response.read_u8().await.unwrap_err()
}
async fn h2_peer() -> (Arc<Carrier>, Requests, Tasks) {
    let (client, peer) = tokio::io::duplex(4096);
    let tasks = Tasks::new();
    let (requests, received) = tokio::sync::mpsc::unbounded_channel();
    tasks.spawn(async move {
        let mut connection = h2::server::Builder::new()
            .initial_window_size(1024)
            .handshake(peer)
            .await
            .unwrap();
        while let Some(request) = connection.accept().await {
            if requests.send(request.unwrap()).is_err() {
                break;
            }
        }
    });
    let dial = Carrier::tcp(Box::new(client), XhttpVersion::H2, 8192);
    let carrier = dial.await.unwrap();
    (carrier, received, tasks)
}

#[tokio::test]
async fn h2_early_response_drains_after_no_error_reset() {
    tokio::time::timeout(Duration::from_secs(5), async {
        for blocked_upload in [false, true] {
            for response_len in [0, 48 * 1024] {
                reset::early(blocked_upload, response_len).await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn h2_upload_failures_and_truncated_responses_are_not_eof() {
    tokio::time::timeout(Duration::from_secs(5), reset::failures())
        .await
        .unwrap();
}
#[tokio::test(start_paused = true)]
async fn h2_receive_idle_retires_unresponsive_carrier() {
    frames::idle().await;
}
#[tokio::test]
async fn h2_no_error_goaway_does_not_complete_a_truncated_response() {
    tokio::time::timeout(Duration::from_secs(5), frames::goaway())
        .await
        .unwrap();
}
#[tokio::test]
async fn h2_early_response_does_not_acknowledge_incomplete_packet() {
    tokio::time::timeout(Duration::from_secs(5), reset::incomplete())
        .await
        .unwrap();
}
#[tokio::test]
async fn h2_no_error_does_not_hide_body_errors_or_finish_server_sends() {
    tokio::time::timeout(Duration::from_secs(5), reset::body_error())
        .await
        .unwrap();
}
#[tokio::test(start_paused = true)]
async fn packet_response_wait_requires_upload_completion_and_observes_cancellation() {
    let timeouts = Timeouts::packet(Duration::from_secs(1), Duration::from_secs(10));
    let cancel = CancellationToken::new();
    timeout_upload(timeouts, &cancel).await;
    cancel_upload(timeouts, cancel).await;
    let (_upload, watch) = Upload::channel();
    let error = timeouts
        .response(
            async { Ok(Response::builder().status(413).body(()).unwrap()) },
            Some(watch),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert!(error.to_string().contains("413"));
}
async fn timeout_upload(timeouts: Timeouts, cancel: &CancellationToken) {
    let (upload, watch) = Upload::channel();

    let mut response =
        Box::pin(timeouts.response(async { Ok(Response::new(())) }, Some(watch), cancel));
    assert!(futures::poll!(&mut response).is_pending());
    for _ in 0..5 {
        tokio::time::advance(Duration::from_secs(9)).await;
        upload.activity.touch();
        assert!(futures::poll!(&mut response).is_pending());
    }
    tokio::time::advance(Duration::from_millis(9999)).await;
    assert!(futures::poll!(&mut response).is_pending());
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_eq!(response.await.unwrap_err().kind(), io::ErrorKind::TimedOut);
}
async fn cancel_upload(timeouts: Timeouts, cancel: CancellationToken) {
    let (mut upload, watch) = Upload::channel();
    upload.finish();
    let mut response = Box::pin(timeouts.response(
        std::future::pending::<io::Result<Response<()>>>(),
        Some(watch),
        &cancel,
    ));
    assert!(futures::poll!(&mut response).is_pending());
    tokio::time::advance(Duration::from_secs(1000)).await;
    assert!(futures::poll!(&mut response).is_pending());
    cancel.cancel();
    assert_eq!(
        response.await.unwrap_err().kind(),
        io::ErrorKind::ConnectionAborted
    );
}
