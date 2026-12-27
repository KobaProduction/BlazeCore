use super::*;
use std::future::Future;
use tokio::sync::oneshot;

async fn notify_first_pending<F: Future>(operation: F, pending: oneshot::Sender<()>) -> F::Output {
    let mut operation = Box::pin(operation);
    let mut pending = Some(pending);
    std::future::poll_fn(|cx| {
        let result = operation.as_mut().poll(cx);
        if result.is_pending()
            && let Some(sender) = pending.take()
        {
            sender.send(()).unwrap();
        }
        result
    })
    .await
}
type Task = tokio::task::JoinHandle<io::Result<()>>;
struct Halves {
    reader: Task,
    writer: Task,
}
struct Peer {
    websocket: Option<WebsocketStream>,
    silent_peer: Option<Box<dyn AsyncStream>>,
}

pub(super) async fn run() {
    for case in ["success", "bad-status", "eof", "timeout", "cancel-reader"] {
        let (client, peer) = tokio::io::duplex(8192);
        let mut stream = EarlyWebsocketStream::new(Box::new(client), handshake_options(32, None));
        stream.write_all(b"early").await.unwrap();
        let halves = start(stream).await;
        if case == "cancel-reader" {
            halves.reader.abort();
        }
        let peer = respond(case, Box::new(peer)).await;

        // A deadline around the task handles cannot rescue a lost operation wakeup.
        let done = finish(case, halves, peer.websocket);
        tokio::time::timeout(Duration::from_secs(5), done)
            .await
            .unwrap_or_else(|_| panic!("split upgrade {case} timed out"));
        drop(peer.silent_peer);
    }
}
async fn start(stream: EarlyWebsocketStream) -> Halves {
    let (mut read, mut write) = tokio::io::split(stream);
    let (reader_pending, reader_ready) = oneshot::channel();
    let (writer_pending, writer_ready) = oneshot::channel();
    let reader = tokio::spawn(async move {
        let mut banner = [0; 6];
        notify_first_pending(read.read_exact(&mut banner), reader_pending).await?;
        assert_eq!(&banner, b"banner");
        io::Result::Ok(())
    });
    let writer = tokio::spawn(async move {
        notify_first_pending(write.write_all(b"tail"), writer_pending).await?;
        write.shutdown().await
    });
    wait_pending(reader_ready, writer_ready).await;
    Halves { reader, writer }
}
async fn wait_pending(reader_ready: oneshot::Receiver<()>, writer_ready: oneshot::Receiver<()>) {
    tokio::time::timeout(Duration::from_secs(5), async {
        reader_ready.await.unwrap();
        writer_ready.await.unwrap();
    })
    .await
    .unwrap();
}
async fn respond(case: &str, mut peer: Box<dyn AsyncStream>) -> Peer {
    let mut websocket = None;
    let mut silent_peer = None;
    if matches!(case, "success" | "cancel-reader") {
        let mut ws = tokio::time::timeout(Duration::from_secs(5), accept(peer, 32, None, b"early"))
            .await
            .unwrap();
        ws.write_all(b"banner").await.unwrap();
        ws.flush().await.unwrap();
        websocket = Some(ws);
    } else {
        reject(case, &mut peer).await;
        silent_peer = (case == "timeout").then_some(peer);
    }
    Peer {
        websocket,
        silent_peer,
    }
}
async fn reject(case: &str, peer: &mut Box<dyn AsyncStream>) {
    let request = tokio::time::timeout(Duration::from_secs(5), ParsedHttpData::parse(peer))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(request.first_line, "GET /wsZWFybHk HTTP/1.1");
    match case {
        "bad-status" => peer
            .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            .await
            .unwrap(),
        "timeout" => tokio::time::advance(crate::util::STREAM_SETUP_TIMEOUT).await,
        _ => (),
    }
}
async fn finish(case: &str, halves: Halves, mut websocket: Option<WebsocketStream>) {
    let Halves { reader, writer } = halves;
    let read = reader.await;
    let write = writer.await.unwrap();
    if matches!(case, "success" | "cancel-reader") {
        if case == "cancel-reader" {
            assert!(read.unwrap_err().is_cancelled());
        } else {
            read.unwrap().unwrap();
        }
        write.unwrap();
        check_tail(websocket.as_mut().unwrap()).await;
    } else {
        check_error(case, read.unwrap().unwrap_err(), write.unwrap_err());
    }
}
async fn check_tail(websocket: &mut WebsocketStream) {
    let mut tail = Vec::new();
    websocket.read_to_end(&mut tail).await.unwrap();
    assert_eq!(tail, b"tail");
}
fn check_error(case: &str, read: io::Error, write: io::Error) {
    assert_eq!(read.kind(), write.kind(), "{case}");
    assert_eq!(read.to_string(), write.to_string(), "{case}");
    if case == "timeout" {
        assert_eq!(read.kind(), io::ErrorKind::TimedOut);
    }
    if case == "bad-status" {
        assert_eq!(read.to_string(), "Bad websocket response status");
    }
}
