use super::*;
use crate::control::flows::FlowEntry;
use crate::control::flows::{FlowContext, FlowRegistry};
use crate::control::tracked_stream::TrackedMessageStream;
use crate::ip_stack::udp_packet::parse_udp_packet;
use std::future::Future;
struct Fixture {
    stack: Stack,
    registry: Arc<FlowRegistry>,
    responses: mpsc::Sender<DestinationResponse>,
    queued: mpsc::Receiver<DestinationResponse>,
    slots: Arc<Budget>,
    peer: SocketAddr,
    sibling: SocketAddr,
}
impl Fixture {
    async fn new() -> Self {
        let mut stack = Stack::default();
        let peer = endpoints().peer;
        let sibling = "127.0.0.1:54".parse().unwrap();
        let (responses, queued) = mpsc::channel(1);
        let occupied =
            untracked_response((PacketBuffer::copy_from_slice(b"occupied"), sibling, peer));
        stack.manager.write_response(occupied).await.unwrap();
        Self {
            stack,
            registry: Arc::default(),
            responses,
            queued,
            slots: one_slot(),
            peer,
            sibling,
        }
    }
    fn register(&self, source: SocketAddr) -> crate::control::flows::FlowGuard {
        FlowContext {
            registry: Arc::clone(&self.registry),
            generation: 1,
            inbound: "test".into(),
            scope: "root".into(),
            protocol: "PacketIo".into(),
        }
        .register(
            "udp",
            &NetLocation::from_ip_addr(source.ip(), source.port()).into(),
            vec!["DIRECT".into()],
            "all",
            Default::default(),
        )
    }
    async fn cancel(&mut self, mut task: Pin<&mut impl Future<Output = ()>>, flow: &FlowEntry) {
        let first = self.queued.try_recv().unwrap();
        let mut delivering = Box::pin(self.stack.manager.write_response(first));
        assert!(futures::poll!(delivering.as_mut()).is_pending());
        assert!(futures::poll!(task.as_mut()).is_pending());
        assert_eq!(flow.counters.totals().1, 6);
        assert_eq!(self.queued.len(), 1);
        assert_eq!(self.slots.available_permits(), 0);

        self.registry.cancel(&flow.id);
        assert!(futures::poll!(task.as_mut()).is_ready());
        assert_eq!(self.slots.available_permits(), 1);
        assert!(self.registry.snapshot(0).connections.is_empty());
        assert!(matches!(
            futures::poll!(delivering.as_mut()),
            Poll::Ready(Ok(()))
        ));
    }
    async fn discard_queued(&mut self) {
        let queued = &mut self.queued;
        let manager = &mut self.stack.manager;
        let mut delivering = Box::pin(manager.write_response(queued.try_recv().unwrap()));
        assert!(matches!(
            futures::poll!(delivering.as_mut()),
            Poll::Ready(Ok(()))
        ));
        drop(delivering);
        assert!(matches!(
            queued.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        self.assert_output(b"occupied");
        assert!(matches!(
            self.stack.output.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
    }
    fn assert_output(&mut self, expected: &[u8]) {
        let (payload, actual_source, actual_peer) =
            parse_udp_packet(self.stack.output.try_recv().unwrap()).unwrap();
        assert_eq!(&*payload, expected);
        assert_eq!((actual_source, actual_peer), (self.sibling, self.peer));
    }
    async fn verify_sibling(&mut self) {
        let (_write_tx, write_rx) = mpsc::channel(1);
        let endpoints = Endpoints::new(self.peer, self.sibling);
        let permit = self.slots.acquire(1).unwrap();
        destination_task(
            endpoints,
            buffered_xudp_replies(1).await,
            write_rx,
            self.responses.clone(),
            permit,
        )
        .await;
        self.stack
            .manager
            .write_response(self.queued.try_recv().unwrap())
            .await
            .unwrap();
        self.assert_output(&0u16.to_be_bytes());
        assert_eq!(self.slots.available_permits(), 1);
    }
}
#[tokio::test(start_paused = true)]
async fn packet_udp_flow_cancel_discards_blocked_and_queued_replies() {
    let mut fixture = Fixture::new().await;
    let source = "127.0.0.1:53".parse().unwrap();
    let guard = fixture.register(source);
    let flow = Arc::clone(&guard.entry);
    let stream = TrackedMessageStream::new(buffered_xudp_replies(3).await, guard);
    let (_write_tx, write_rx) = mpsc::channel(1);
    let endpoints = Endpoints::new(fixture.peer, source);
    let permit = fixture.slots.acquire(1).unwrap();
    let mut task = Box::pin(destination_task(
        endpoints,
        Box::new(stream),
        write_rx,
        fixture.responses.clone(),
        permit,
    ));
    assert!(futures::poll!(task.as_mut()).is_pending());
    assert_eq!(flow.counters.totals().1, 4);
    fixture.cancel(task.as_mut(), &flow).await;
    fixture.discard_queued().await;
    fixture.verify_sibling().await;
}
