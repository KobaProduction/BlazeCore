use super::*;
pub(super) async fn early(blocked_upload: bool, response_len: usize) {
    let (carrier, mut requests, _server) = h2_peer().await;
    let tasks = Tasks::new();
    let budget = Arc::new(Budget::new(Some(16 * 1024)));
    let memory = Memory::new(budget.clone(), Some(16 * 1024));
    let (mut upload, body) = pipe(memory.clone());
    let data = vec![7; if blocked_upload { 2048 } else { 1024 }];
    upload.write_all(&data).await.unwrap();
    let expected: Vec<_> = (0..response_len).map(|i| (i % 251) as u8).collect();
    let request = post(body);
    let (response, ()) = tokio::join!(
        carrier.request(request, memory.clone(), &tasks, Duration::from_secs(1)),
        early_response(&mut requests, &data, &expected)
    );
    verify_body(response.unwrap().into_body(), upload, expected, &tasks).await;
    assert_eq!(budget.snapshot().active, 0);
    probe(&carrier, &mut requests, memory).await;
    assert_eq!(budget.snapshot().active, 0);
}
async fn verify_body(mut response: Reader, mut upload: Writer, expected: Vec<u8>, tasks: &Tasks) {
    upload.closed().await;
    assert!(upload.write_all(b"after reset").await.is_err());
    let mut actual = Vec::new();
    response.read_to_end(&mut actual).await.unwrap();
    assert_eq!(actual, expected);
    tasks.wait().await;
    assert!(!tasks.cancel.is_cancelled());
    drop(response);
    drop(upload);
}
async fn early_response(requests: &mut Requests, data: &[u8], expected: &[u8]) {
    let (request, mut respond) = requests.recv().await.unwrap();
    let mut incoming = request.into_body();
    assert_eq!(incoming.data().await.unwrap().unwrap(), &data[..1024]);
    // Leave the upload open, including its exhausted window in the blocked case.
    let mut send = respond
        .send_response(Response::new(()), expected.is_empty())
        .unwrap();
    if !expected.is_empty() {
        send.send_data(Bytes::copy_from_slice(expected), true)
            .unwrap();
    }
    // h2 queues NO_ERROR after the complete response when these handles drop.
}
async fn probe(carrier: &Arc<Carrier>, requests: &mut Requests, memory: Memory) {
    // The reset belongs to one stream, not the pooled connection.
    let probe_tasks = Tasks::new();
    let request = Request::get("http://localhost/probe")
        .body(Body::Empty)
        .unwrap();
    let (probe, ()) = tokio::join!(
        carrier.request(request, memory, &probe_tasks, Duration::from_secs(1)),
        async {
            let (_, mut respond) = requests.recv().await.unwrap();
            let mut send = respond.send_response(Response::new(()), false).unwrap();
            send.send_data(Bytes::from_static(b"reused"), true).unwrap();
        }
    );
    let mut actual = Vec::new();
    let mut response = probe.unwrap().into_body();
    response.read_to_end(&mut actual).await.unwrap();
    assert_eq!(actual, b"reused");
    probe_tasks.wait().await;
}

enum Failure {
    Reset(h2::Reason),
    Body,
    Cancel,
    Disconnect,
}
pub(super) async fn failures() {
    for failure in [
        Failure::Reset(h2::Reason::NO_ERROR),
        Failure::Reset(h2::Reason::CANCEL),
        Failure::Reset(h2::Reason::INTERNAL_ERROR),
        Failure::Body,
        Failure::Cancel,
        Failure::Disconnect,
    ] {
        fail(failure).await;
    }
}
fn post(body: Reader) -> Request<Body> {
    Request::post("http://localhost/stream-one")
        .body(Body::stream(body))
        .unwrap()
}
async fn fail(failure: Failure) {
    let (carrier, mut requests, server) = h2_peer().await;
    let tasks = Tasks::new();
    let memory = Memory::new(Arc::new(Budget::new(Some(16 * 1024))), Some(16 * 1024));
    let (mut upload, body) = pipe(memory.clone());
    let request = post(body);
    let (response, mut send) = tokio::join!(
        carrier.request(request, memory, &tasks, Duration::from_secs(1)),
        prefix(&mut requests)
    );
    let mut response = response.unwrap().into_body();
    read_prefix(&mut response).await;
    let injection = failure.inject(&mut send, &mut upload, &tasks, &server);
    injection.await;
    upload.closed().await;
    assert!(response.read(&mut [0; 1]).await.is_err());
    tasks.wait().await;
    let quiet = matches!(failure, Failure::Reset(h2::Reason::NO_ERROR));
    assert_eq!(tasks.cancel.is_cancelled(), !quiet);
}
async fn read_prefix(response: &mut Reader) {
    let mut prefix = [0; 6];
    response.read_exact(&mut prefix).await.unwrap();
    assert_eq!(&prefix, b"prefix");
}
async fn prefix(requests: &mut Requests) -> h2::SendStream<Bytes> {
    let (_request, mut respond) = requests.recv().await.unwrap();
    let mut send = respond.send_response(Response::new(()), false).unwrap();
    send.send_data(Bytes::from_static(b"prefix"), false)
        .unwrap();
    send
}
impl Failure {
    async fn inject(
        &self,
        send: &mut h2::SendStream<Bytes>,
        upload: &mut Writer,
        tasks: &Tasks,
        server: &Tasks,
    ) {
        match *self {
            Failure::Reset(reason) => send.send_reset(reason),
            Failure::Body => upload.fail(io::ErrorKind::UnexpectedEof.into()).await,
            Failure::Cancel => tasks.cancel.cancel(),
            Failure::Disconnect => server.cancel.cancel(),
        }
    }
}
pub(super) async fn incomplete() {
    let (carrier, mut requests, _server) = h2_peer().await;
    let tasks = Tasks::new();
    let budget = Arc::new(Budget::new(Some(16 * 1024)));
    let memory = Memory::new(budget.clone(), Some(16 * 1024));
    let (request, written) = packet(&memory);
    let reservation = carrier.reserve().await.unwrap();
    let timeouts = Timeouts::packet(Duration::from_secs(1), Duration::from_secs(1));
    let (response, ()) = tokio::join!(
        carrier.request_reserved(request, memory, &tasks, timeouts.reserved(reservation)),
        ack(&mut requests)
    );
    assert!(response.is_err());
    assert!(written.await.is_err());
    tasks.wait().await;
    assert!(tasks.cancel.is_cancelled());
    assert_eq!(budget.snapshot().active, 0);
}
fn packet(memory: &Memory) -> (Request<Body>, tokio::sync::oneshot::Receiver<()>) {
    let (signal, written) = UploadSignal::channel();
    let request = Request::post("http://localhost/packet/0")
        .extension(signal)
        .body(Body::Chunks(vec![memory.copy(&[7; 2048]).unwrap()].into()))
        .unwrap();
    (request, written)
}
async fn ack(requests: &mut Requests) {
    let (request, mut respond) = requests.recv().await.unwrap();
    let mut incoming = request.into_body();
    assert_eq!(incoming.data().await.unwrap().unwrap().len(), 1024);
    respond.send_response(Response::new(()), true).unwrap();
}
pub(super) async fn body_error() {
    let (carrier, mut requests, _server) = h2_peer().await;
    let Sender::H2 { sender, .. } = &carrier.sender else {
        unreachable!()
    };
    let mut sender = sender.clone().ready().await.unwrap();
    let (response, mut send) = sender
        .send_request(
            Request::post("http://localhost/stream-one")
                .body(())
                .unwrap(),
            false,
        )
        .unwrap();
    reset(&mut requests, &mut send).await;
    check_send(send).await;
    assert!(response.await.unwrap().into_body().data().await.is_none());
}
async fn reset(requests: &mut Requests, send: &mut h2::SendStream<Bytes>) {
    let (request, mut respond) = requests.recv().await.unwrap();
    respond.send_response(Response::new(()), true).unwrap();
    drop((request, respond));
    let reason = futures::future::poll_fn(|cx| send.poll_reset(cx))
        .await
        .unwrap();
    assert_eq!(reason, h2::Reason::NO_ERROR);
}
async fn check_send(mut send: h2::SendStream<Bytes>) {
    assert!(
        futures::future::poll_fn(|cx| send.poll_capacity(cx))
            .await
            .is_none()
    );
    let error = H2SendError::Stream(io::ErrorKind::BrokenPipe.into());
    assert!(error.peer_sent_no_error(&mut send));
    // A reset can arrive between the body EOF poll and sending the final DATA frame.
    let error = H2SendError::Stream(io::Error::other(
        send.send_data(Bytes::new(), true).unwrap_err(),
    ));
    assert!(error.peer_sent_no_error(&mut send));
    let error = H2SendError::Local(io::ErrorKind::UnexpectedEof.into());
    assert!(!error.peer_sent_no_error(&mut send));
    assert!(send_h2(Body::Empty, send).await.is_err());
}
