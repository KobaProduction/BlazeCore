use super::*;
use crate::{http_router::Target, tcp::proxy_protocol::Version};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

const WAIT: Duration = Duration::from_secs(3);

fn target(listener: &TcpListener, pending: &Arc<Pending>) -> Target {
    Target {
        inbound: "backend".into(),
        address: Some(listener.local_addr().unwrap()),
        send_proxy_protocol: Some(Version::V1),
        pending: Some(pending.clone()),
        ..Default::default()
    }
}

async fn forward(target: Target) -> io::Result<()> {
    let source = Some(([192, 0, 2, 1], 5000).into());
    let local = Some(([192, 0, 2, 2], 443).into());
    let mut socket = target.connect(source, local).await?;
    socket.write_all(b"private").await
}

#[tokio::test]
async fn reassigned_listener_never_receives_old_proxy_header_or_payload() {
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        timeout(WAIT, replace_owner(bind)).await.unwrap();
    }
}

async fn replace_owner(bind: &str) {
    let listener = TcpListener::bind(bind).await.unwrap();
    let old = Arc::new(Pending::default());
    let target = target(&listener, &old);
    let lifetime = target.lifetime.clone();
    let task = tokio::spawn(forward(target));
    let (mut stream, peer) = listener.accept().await.unwrap();
    let next = Pending::default();
    next.admission(&stream, peer).confirm();
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    lifetime.cancel();
    let result = task.await.unwrap();
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.unwrap();
    assert!(bytes.is_empty());
    assert!(old.entries.lock().is_empty());
}

#[tokio::test]
async fn only_matching_accept_releases_forward_and_rejection_fails_early() {
    for bind in ["127.0.0.1:0", "[::1]:0"] {
        for accept in [false, true] {
            timeout(WAIT, matching_owner(bind, accept)).await.unwrap();
        }
    }
}

async fn matching_owner(bind: &str, accept: bool) {
    let listener = TcpListener::bind(bind).await.unwrap();
    let pending = Arc::new(Pending::default());
    let task = tokio::spawn(forward(target(&listener, &pending)));
    let (mut stream, peer) = listener.accept().await.unwrap();
    let admission = pending.admission(&stream, peer);
    if accept {
        admission.confirm();
        task.await.unwrap().unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"PROXY TCP4 192.0.2.1 192.0.2.2 5000 443\r\nprivate");
    } else {
        drop(admission);
        let error = task.await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    }
    assert!(pending.entries.lock().is_empty());
}

#[test]
fn cancelled_ticket_cleans_up_and_duplicate_cannot_replace_the_sender() {
    let pending = Pending::default();
    let key = (([127, 0, 0, 1], 5000).into(), ([127, 0, 0, 1], 443).into());
    let (ticket, receiver) = pending.register(key).unwrap();
    assert!(pending.register(key).is_err());
    assert_eq!(pending.entries.lock().len(), 1);
    drop(receiver);
    drop(ticket);
    assert!(pending.entries.lock().is_empty());
}
