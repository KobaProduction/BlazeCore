use super::*;
const COUNT: u16 = 128;
const FLOWS: usize = 4;
#[tokio::test(start_paused = true)]
async fn buffered_xudp_replies_survive_response_queue_backpressure() {
    let (_write_tx, write_rx) = mpsc::channel(1);
    let (response_tx, mut response_rx) = mpsc::channel(RESPONSE_CHANNEL_SIZE);
    let slots = Arc::new(Budget::new(Some(1)));
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(destination_task(
        endpoints(),
        buffered_xudp_replies(COUNT).await,
        write_rx,
        response_tx,
        slots.acquire(1).unwrap(),
    ));
    tokio::time::timeout(Duration::from_secs(1), async {
        check_sequence(&mut response_rx).await;
        tasks.join_next().await.unwrap().unwrap();
    })
    .await
    .unwrap();
    assert_eq!(slots.available_permits(), 1);
}
async fn check_sequence(response_rx: &mut mpsc::Receiver<DestinationResponse>) {
    let Endpoints { peer, source } = endpoints();
    for sequence in 0..COUNT {
        let (payload, actual_source, actual_peer) = response_rx.recv().await.unwrap().message;
        assert_eq!(&*payload, &sequence.to_be_bytes());
        assert_eq!((actual_source, actual_peer), (source, peer));
    }
}

#[tokio::test(start_paused = true)]
async fn manager_replies_survive_tun_queue_backpressure() {
    let stack = Stack::default();
    let manager = stack.manager;
    let (unused, _) = mpsc::channel(1);
    let (mut received, _) = UdpHandler::new(stack.output, unused, stack.wake).split();
    let responses = manager.destination_tasks.responses.clone();
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(manager.run());
    tasks.spawn(send_responses(responses));
    tokio::time::timeout(Duration::from_secs(1), async {
        for sequence in 0..COUNT {
            let (payload, _, _) = received.next().await.unwrap();
            assert_eq!(&*payload, &sequence.to_be_bytes());
        }
    })
    .await
    .unwrap();
    tasks.shutdown().await;
}
async fn send_responses(responses: mpsc::Sender<DestinationResponse>) -> io::Result<()> {
    for sequence in 0..COUNT {
        responses
            .send(response(&sequence.to_be_bytes()))
            .await
            .unwrap();
    }
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn backpressured_reply_releases_destination_on_every_exit_path() {
    for completion in ["success", "closed", "timeout", "cancel"] {
        release(completion).await;
    }
}
async fn release(completion: &str) {
    let (_write_tx, write_rx) = mpsc::channel(1);
    let (response_tx, response_rx) = mpsc::channel(1);
    response_tx.send(response(b"occupied")).await.unwrap();
    let slots = one_slot();
    let mut task = Box::pin(destination_task(
        endpoints(),
        buffered_xudp_replies(1).await,
        write_rx,
        response_tx,
        slots.acquire(1).unwrap(),
    ));
    assert!(futures::poll!(task.as_mut()).is_pending());
    assert_eq!(slots.available_permits(), 0);
    assert_eq!(response_rx.len(), 1);
    finish(completion, response_rx, task).await;
    assert_eq!(slots.available_permits(), 1);
}
async fn finish(
    completion: &str,
    response_rx: mpsc::Receiver<DestinationResponse>,
    task: impl std::future::Future<Output = ()>,
) {
    match completion {
        "success" => finish_success(response_rx, task).await,
        "closed" => {
            drop(response_rx);
            task.await;
        }
        "timeout" => {
            tokio::time::advance(WRITE_TIMEOUT).await;
            task.await;
            assert_eq!(response_rx.len(), 1);
        }
        "cancel" => drop(task),
        _ => unreachable!(),
    }
}

async fn finish_success(
    mut response_rx: mpsc::Receiver<DestinationResponse>,
    task: impl std::future::Future<Output = ()>,
) {
    response_rx.recv().await.unwrap();
    task.await;
    let (payload, _, _) = response_rx.recv().await.unwrap().message;
    assert_eq!(&*payload, &0u16.to_be_bytes());
}
#[tokio::test(start_paused = true)]
async fn buffered_reply_bursts_share_capacity_without_losing_other_flows() {
    let (responses, received) = mpsc::channel(1);
    let slots = Arc::new(Budget::new(Some(FLOWS)));
    let mut tasks = tokio::task::JoinSet::new();
    let mut writers = Vec::new();
    for flow in 0..FLOWS {
        let (tx, rx) = mpsc::channel(1);
        writers.push(tx);
        let stream = buffered_xudp_replies(COUNT).await;
        tasks.spawn(destination_task(
            flow_endpoints(flow),
            stream,
            rx,
            responses.clone(),
            slots.acquire(1).unwrap(),
        ));
    }
    drop(responses);
    check_bursts(received, tasks).await;
    assert_eq!(slots.available_permits(), FLOWS);
}
fn flow_endpoints(index: usize) -> Endpoints {
    let peer = SocketAddr::from(([10, 0, 0, 2], 1000 + index as u16));
    Endpoints::new(peer, endpoints().source)
}
async fn check_bursts(
    mut received: mpsc::Receiver<DestinationResponse>,
    mut tasks: tokio::task::JoinSet<()>,
) {
    let mut next = [0u16; FLOWS];
    tokio::time::timeout(Duration::from_secs(1), async {
        while let Some(response) = received.recv().await {
            let (payload, _, peer) = response.message;
            let sequence = &mut next[usize::from(peer.port() - 1000)];
            assert_eq!(&*payload, &sequence.to_be_bytes());
            *sequence += 1;
        }
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(next, [COUNT; FLOWS]);
}
#[tokio::test(start_paused = true)]
async fn closed_tun_output_stops_the_udp_manager() {
    let stack = Stack::default();
    let manager = stack.manager;
    manager
        .destination_tasks
        .responses
        .send(response(b"reply"))
        .await
        .unwrap();
    drop(stack.output);
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), manager.run())
            .await
            .unwrap()
            .unwrap_err()
            .kind(),
        io::ErrorKind::BrokenPipe
    );
}
