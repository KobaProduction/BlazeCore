use super::*;
use std::future::Future;
struct Fixture {
    bytes: Arc<Budget>,
    destinations: Arc<Budget>,
    state: Arc<FlushState>,
    write_tx: mpsc::Sender<QueuedPacket>,
    response_rx: mpsc::Receiver<DestinationResponse>,
}

fn fixture(
    accept_next_before_flush: bool,
) -> (
    Fixture,
    mpsc::Receiver<QueuedPacket>,
    mpsc::Sender<DestinationResponse>,
) {
    let bytes = Arc::new(Budget::new(Some(6)));
    let destinations = one_slot();
    let state = Arc::new(FlushState {
        accept_next_before_flush,
        ..Default::default()
    });
    let (write_tx, write_rx) = mpsc::channel(1);
    let (response_tx, response_rx) = mpsc::channel(1);
    let first =
        QueuedPacket::reserve(PacketBuffer::copy_from_slice(b"packet"), &bytes, true).unwrap();
    assert!(write_tx.try_send(first).is_ok());
    let fixture = Fixture {
        bytes,
        destinations,
        state,
        write_tx,
        response_rx,
    };
    (fixture, write_rx, response_tx)
}
fn stalled(
    endpoints: Endpoints,
    accept_next_before_flush: bool,
) -> (Fixture, impl Future<Output = ()> + Send + 'static) {
    let (fixture, write_rx, response_tx) = fixture(accept_next_before_flush);
    if accept_next_before_flush {
        let message = (
            PacketBuffer::copy_from_slice(b"occupied"),
            endpoints.source,
            endpoints.peer,
        );
        response_tx.try_send(untracked_response(message)).unwrap();
    }
    let stream = Box::new(StalledFlush(fixture.state.clone()));
    let permit = fixture.destinations.acquire(1).unwrap();
    let task = destination_task(endpoints, stream, write_rx, response_tx, permit);
    (fixture, task)
}

#[tokio::test(start_paused = true)]
async fn packet_udp_flushes_a_deferred_original_while_the_reply_queue_is_full() {
    let peer = "10.0.0.2:1234".parse().unwrap();
    let source = "127.0.0.1:443".parse().unwrap();
    let (mut fixture, task) = stalled(Endpoints::new(peer, source), true);
    let mut task = Box::pin(task);
    check_flush(&fixture, task.as_mut()).await;
    check_reply(&mut fixture.response_rx, task.as_mut(), peer, source).await;
    drop(fixture.write_tx);
    task.await;
    assert_eq!(fixture.destinations.available_permits(), 1);
}

async fn check_flush(fixture: &Fixture, mut task: Pin<&mut impl Future<Output = ()>>) {
    assert!(futures::poll!(task.as_mut()).is_pending());
    assert_eq!(
        fixture.bytes.available_permits(),
        0,
        "the deferred original is charged"
    );
    fixture.state.early_reply.store(true, Ordering::Release);
    assert!(futures::poll!(task.as_mut()).is_pending());
    assert!(!fixture.state.early_reply.load(Ordering::Acquire));
    assert_eq!(fixture.response_rx.len(), 1);
    assert_eq!(
        fixture.bytes.available_permits(),
        6,
        "the original must flush before space is freed for the reply"
    );
}
async fn check_reply(
    response_rx: &mut mpsc::Receiver<DestinationResponse>,
    mut task: Pin<&mut impl Future<Output = ()>>,
    peer: SocketAddr,
    source: SocketAddr,
) {
    let (occupied, _, _) = response_rx.try_recv().unwrap().message;
    assert_eq!(&*occupied, b"occupied");
    assert!(futures::poll!(task.as_mut()).is_pending());
    let (reply, sender, recipient) = response_rx.try_recv().unwrap().message;
    assert_eq!(&*reply, b"early reply");
    assert_eq!((sender, recipient), (source, peer));
    assert!(matches!(
        response_rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
}

#[tokio::test(start_paused = true)]
async fn packet_permit_survives_pending_flush_and_all_termination_paths() {
    for completion in ["success", "error", "timeout", "cancel"] {
        let pair = Endpoints::new(
            "127.0.0.1:1234".parse().unwrap(),
            "127.0.0.1:4321".parse().unwrap(),
        );
        let (fixture, task) = stalled(pair, false);
        let task = tokio::spawn(task);
        fixture.state.entered.notified().await;
        assert_eq!(fixture.bytes.available_permits(), 0);
        assert_eq!(fixture.destinations.available_permits(), 0);
        finish(completion, &fixture.state, &task).await;
        drop(fixture.write_tx);
        let result = task.await;
        assert!(result.is_ok() || completion == "cancel" && result.unwrap_err().is_cancelled());
        assert_eq!(fixture.bytes.available_permits(), 6);
        assert_eq!(fixture.destinations.available_permits(), 1);
    }
}
async fn finish(completion: &str, state: &FlushState, task: &tokio::task::JoinHandle<()>) {
    match completion {
        "success" | "error" => {
            state.mode.store(
                if completion == "success" { 1 } else { 2 },
                Ordering::Release,
            );
            state.waker.wake();
        }
        "timeout" => tokio::time::advance(WRITE_TIMEOUT + Duration::from_secs(1)).await,
        "cancel" => task.abort(),
        _ => unreachable!(),
    }
}
