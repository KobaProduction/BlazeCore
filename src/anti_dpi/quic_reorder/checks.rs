use super::*;
pub(super) async fn check_pacing(queue: &mut SendQueue) {
    let pacing = queue.pacing.as_mut().unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(pacing.poll(&mut cx).is_ready());
    pacing.accepted();
    tokio::time::advance(Duration::from_millis(19)).await;
    assert!(pacing.poll(&mut cx).is_pending());
    std::future::poll_fn(|cx| pacing.poll(cx)).await;
}
pub(super) fn reorder_budget() -> QuicReorderBudget {
    QuicReorderBudget::default()
        .with_max_initial_datagrams(4)
        .unwrap()
        .with_initial_order(&[4, 1, 3, 2])
        .unwrap()
        .with_inter_send_delay_ms(20)
        .unwrap()
}
pub(super) fn originals(last: u64) -> Box<Originals> {
    let mut originals = Originals::new(b"first", 0);
    originals.push(b"second", 1);
    originals.push(b"third", last);
    originals
}
pub(super) fn timer() -> Pin<Box<Sleep>> {
    Box::pin(sleep_until(Instant::now() + Duration::from_secs(1)))
}
pub(super) fn order(queue: &SendQueue) -> [u64; 3] {
    std::array::from_fn(|index| {
        queue.originals.packets[index]
            .as_ref()
            .unwrap()
            .packet_number
    })
}
