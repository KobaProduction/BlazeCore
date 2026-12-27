use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::h2mux::h2mux_server_session::InboundStream;
use crate::http2::transport::tests::{Fault, cases};
use tokio::io::DuplexStream;
struct TransportCase {
    padding: bool,
    lazy: bool,
}

#[tokio::test]
async fn stream_errors_preserve_transport_causes_with_and_without_padding() {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        for padding in [false, true] {
            for lazy in [false, true] {
                for (make_error, local) in cases() {
                    TransportCase { padding, lazy }
                        .exercise(Fault::new(make_error), local)
                        .await;
                }
            }
        }
    })
    .await
    .unwrap();
}
impl TransportCase {
    async fn exercise(&self, fault: Fault, local: bool) {
        let Self { padding, lazy } = *self;
        let (client, peer) = tokio::io::duplex(8192);
        let (accepted_tx, accepted_rx) = oneshot::channel();
        let server = tokio::spawn(accept(peer, accepted_tx));
        let (session, mut stream) = open(&fault, client, padding).await;
        let inbound = if lazy {
            None
        } else {
            Some(warmup(&mut stream, accepted_rx).await)
        };
        fault.inject();
        let error = stream.read_u8().await.unwrap_err();
        self.check(error, local);
        drop(inbound);
        drop(stream);
        drop(session);
        server.abort();
        let _ = server.await;
    }
    fn check(&self, error: io::Error, local: bool) {
        let Self { padding, lazy } = *self;
        assert_eq!(
            crate::clash_api::probes::local_failure(&error),
            local,
            "padding={padding} lazy={lazy}: {error:?}"
        );
    }
}
async fn accept(peer: DuplexStream, accepted_tx: oneshot::Sender<InboundStream>) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut session = super::super::H2MuxServerSession::new(peer, &resources)
        .await
        .unwrap();
    let inbound = session.accept().await.unwrap();
    accepted_tx.send(inbound).ok().unwrap();
    while session.accept().await.is_some() {}
}
async fn open(
    fault: &Fault,
    client: DuplexStream,
    padding: bool,
) -> (H2MuxClientSession, Box<dyn AsyncStream>) {
    let options = H2MuxOptions {
        padding,
        ..Default::default()
    };
    let mut session = H2MuxClientSession::new(fault.wrap(client), &options)
        .await
        .unwrap();
    let stream = session
        .open_tcp(&NetLocation::from_str("example.com:80", None).unwrap())
        .await
        .unwrap();
    (session, stream)
}
async fn warmup(
    stream: &mut Box<dyn AsyncStream>,
    accepted_rx: oneshot::Receiver<InboundStream>,
) -> InboundStream {
    stream.write_all(b"x").await.unwrap();
    let mut inbound = accepted_rx.await.unwrap();
    inbound.stream.write_all(b"y").await.unwrap();
    assert_eq!(stream.read_u8().await.unwrap(), b'y');
    inbound
}
#[tokio::test]
async fn streams_own_driver_until_last_stream_is_dropped() {
    for _ in 0..16 {
        let (client, peer) = tokio::io::duplex(65536);
        let peer = tokio::spawn(echo(peer));
        let mut session = H2MuxClientSession::new(client, &H2MuxOptions::default())
            .await
            .unwrap();
        let owner = Arc::downgrade(&session._driver_handle);
        let closed = Arc::clone(&session.is_closed);
        let destination = NetLocation::from_str("example.com:443", None).unwrap();
        let mut stream = session.open_tcp(&destination).await.unwrap();
        assert_eq!(session.active_streams(), 1);
        drop(session);
        exchange(&mut stream).await;
        drop(stream);
        assert!(owner.upgrade().is_none());
        wait_closed(&closed).await;
        peer.abort();
        let _ = peer.await;
    }
}
async fn echo(peer: DuplexStream) {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut session = super::super::H2MuxServerSession::new(peer, &resources)
        .await
        .unwrap();
    let mut inbound = session.accept().await.unwrap();
    let mut bytes = [0; 3];
    inbound.stream.read_exact(&mut bytes).await.unwrap();
    inbound.stream.write_all(&bytes).await.unwrap();
    inbound.stream.flush().await.unwrap();
    while session.accept().await.is_some() {}
}
async fn exchange(stream: &mut Box<dyn AsyncStream>) {
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        stream.write_all(b"abc").await.unwrap();
        stream.flush().await.unwrap();
        let mut bytes = [0; 3];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"abc");
    })
    .await
    .unwrap();
}
async fn wait_closed(closed: &AtomicBool) {
    tokio::time::timeout(std::time::Duration::from_secs(1), async {
        while !closed.load(Ordering::Relaxed) {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}
#[tokio::test]
async fn last_stream_drop_drains_tail_after_peer_half_close() {
    let (client, peer) = tokio::io::duplex(65536);
    let peer = tokio::spawn(half_close(peer));
    send_tail(client).await;
    let tail = tokio::time::timeout(std::time::Duration::from_secs(1), peer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(tail, b"FINAL-TAIL");
}
async fn send_tail(client: DuplexStream) {
    let options = H2MuxOptions {
        padding: false,
        ..Default::default()
    };
    let mut session = H2MuxClientSession::new(client, &options).await.unwrap();
    let destination = NetLocation::from_str("example.com:443", None).unwrap();
    let mut stream = session.open_tcp(&destination).await.unwrap();
    drop(session);
    stream.write_all(b"warmup").await.unwrap();
    stream.read_to_end(&mut Vec::new()).await.unwrap();
    stream.write_all(b"FINAL-TAIL").await.unwrap();
    stream.flush().await.unwrap();
    stream.shutdown().await.unwrap();
    drop(stream);
}
async fn half_close(mut peer: DuplexStream) -> Vec<u8> {
    SessionRequest::decode(&mut peer).await.unwrap();
    let mut connection = h2::server::handshake(peer).await.unwrap();
    let (request, mut respond) = connection.accept().await.unwrap().unwrap();
    let send = respond
        .send_response(http::Response::new(()), false)
        .unwrap();
    let receive = request.into_body();
    let read = read_tail(receive, send);
    tokio::pin!(read);
    tokio::select! {
        _tail = &mut read => _tail,
        _accepted = connection.accept() => {
            assert!(!matches!(_accepted, Some(Ok(_))));
            read.await
        }
    }
}
async fn read_tail(mut receive: h2::RecvStream, mut send: h2::SendStream<Bytes>) -> Vec<u8> {
    let warmup = receive.data().await.unwrap().unwrap();
    assert!(warmup.ends_with(b"warmup"));
    receive
        .flow_control()
        .release_capacity(warmup.len())
        .unwrap();
    send.send_data(Bytes::from_static(&[0]), true).unwrap();

    let mut tail = Vec::new();
    while let Some(data) = receive.data().await {
        let data = data.unwrap();
        receive.flow_control().release_capacity(data.len()).unwrap();
        tail.extend_from_slice(&data);
    }
    tail
}
#[tokio::test(start_paused = true)]
async fn last_owner_drain_is_bounded_when_peer_stalls() {
    let (client, _peer) = tokio::io::duplex(64);
    let mut session = H2MuxClientSession::new(client, &H2MuxOptions::default())
        .await
        .unwrap();
    let closed = Arc::clone(&session.is_closed);
    let destination = NetLocation::from_str("example.com:443", None).unwrap();
    let stream = session.open_tcp(&destination).await.unwrap();
    drop(session);
    drop(stream);
    tokio::task::yield_now().await;
    assert!(!closed.load(Ordering::Relaxed));
    tokio::time::sleep(SHUTDOWN_DRAIN_TIMEOUT + std::time::Duration::from_millis(1)).await;
    assert!(closed.load(Ordering::Relaxed));
}

#[test]
fn test_session_clone() {
    fn assert_clone<T: Clone>() {}
    assert_clone::<H2MuxClientSession>();
}
