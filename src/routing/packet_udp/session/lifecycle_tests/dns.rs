use super::*;
use hickory_resolver::proto::{
    op::{Message, Query},
    rr::{Name, RecordType},
};
#[derive(Debug)]
struct DelayedDns;
impl Resolver for DelayedDns {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        unreachable!()
    }
    fn exchange(&self, bytes: Vec<u8>) -> crate::resolver::DnsExchangeFuture {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            Ok(Message::from_vec(&bytes)
                .unwrap()
                .into_response()
                .to_vec()
                .unwrap())
        })
    }
}
fn query(id: u16, budget: &Arc<Budget>) -> QueuedPacket {
    let mut query = Message::query();
    query.metadata.id = id;
    query.add_query(Query::query(
        Name::from_ascii("queued.example.").unwrap(),
        if id.is_multiple_of(2) {
            RecordType::TXT
        } else {
            RecordType::A
        },
    ));
    QueuedPacket::reserve(
        PacketBuffer::copy_from_slice(&query.to_vec().unwrap()),
        budget,
        true,
    )
    .unwrap()
}
fn stream() -> Box<dyn AsyncMessageStream> {
    let context =
        Arc::new(crate::dns::DnsContext::new(Default::default(), Arc::new(DelayedDns)).unwrap());
    context.udp_stream()
}
#[tokio::test(start_paused = true)]
async fn queued_fake_dns_writes_continue_polling_delayed_replies() {
    let budget = Arc::new(Budget::new(Some(4096)));
    let slots = Arc::new(Budget::new(Some(1)));
    let (tx, rx) = mpsc::channel(8);
    let (responses, mut received) = mpsc::channel(8);
    for id in 0..8 {
        assert!(tx.try_send(query(id, &budget)).is_ok());
    }
    let addresses = Endpoints::new(endpoints().peer, "198.18.0.1:53".parse().unwrap());
    let task = tokio::spawn(destination_task(
        addresses,
        stream(),
        rx,
        responses,
        slots.acquire(1).unwrap(),
    ));
    check_order(&mut received).await;
    drop(tx);
    task.await.unwrap();
    assert_eq!(budget.available_permits(), 4096);
    assert_eq!(slots.available_permits(), 1);
}
async fn check_order(received: &mut mpsc::Receiver<DestinationResponse>) {
    tokio::time::timeout(Duration::from_secs(1), async {
        for id in 0..8 {
            let (bytes, source, peer) = received.recv().await.unwrap().message;
            assert_eq!(source, "198.18.0.1:53".parse().unwrap());
            assert_eq!(peer, "10.0.0.2:1234".parse().unwrap());
            assert_eq!(Message::from_vec(&bytes).unwrap().metadata.id, id);
        }
    })
    .await
    .unwrap();
}
