use super::*;
pub(super) async fn retry() {
    for queued_syn in [false, true] {
        let (session, rx) = warm_session();
        let backlog = backlog(queued_syn);
        fill(&session, backlog);
        let destination = NetLocation::from_str("example.org:443", None).unwrap();
        let mut opening = Box::pin(session.try_open_stream(destination));
        assert!(futures::poll!(&mut opening).is_pending());
        check_queue(rx, backlog, queued_syn);
        let result = opening.await;
        if queued_syn {
            assert_eq!(result.err().unwrap().kind(), io::ErrorKind::BrokenPipe);
        } else {
            assert!(result.unwrap().is_none());
        }
        assert!(!session.is_reusable());
        assert!(session.state.streams.lock().is_empty());
    }
}
fn check_queue(mut rx: mpsc::Receiver<OutgoingMessage>, backlog: usize, queued_syn: bool) {
    rx.close();
    drain(&mut rx, backlog);
    if queued_syn {
        check_syn(&mut rx);
    }
    assert!(rx.is_empty());
    drop(rx);
}

fn backlog(queued_syn: bool) -> usize {
    if queued_syn {
        STREAM_CHANNEL_BUFFER - 1
    } else {
        STREAM_CHANNEL_BUFFER
    }
}
fn fill(session: &AnyTlsClientSession, backlog: usize) {
    for _ in 0..backlog {
        session
            .state
            .outgoing_tx
            .try_send(OutgoingMessage::Fin { stream_id: 1 })
            .unwrap();
    }
}
fn drain(rx: &mut mpsc::Receiver<OutgoingMessage>, backlog: usize) {
    for _ in 0..backlog {
        assert!(matches!(
            rx.try_recv().unwrap(),
            OutgoingMessage::Fin { stream_id: 1 }
        ));
    }
}
fn check_syn(rx: &mut mpsc::Receiver<OutgoingMessage>) {
    assert!(matches!(
        rx.try_recv().unwrap(),
        OutgoingMessage::Control {
            cmd: Command::Syn,
            stream_id: 2,
            ..
        }
    ));
}
pub(super) async fn close() {
    let (session, mut rx) = warm_session();
    fill(&session, STREAM_CHANNEL_BUFFER);
    let destination = NetLocation::from_str("example.org:443", None).unwrap();
    let mut opening = Box::pin(session.try_open_stream(destination));
    assert!(futures::poll!(&mut opening).is_pending());
    session.close();
    drain(&mut rx, 1);
    assert!(matches!(
        futures::poll!(&mut opening),
        Poll::Ready(Ok(None))
    ));
    drain(&mut rx, STREAM_CHANNEL_BUFFER - 1);
    assert!(matches!(
        rx.try_recv(),
        Err(mpsc::error::TryRecvError::Empty)
    ));
    assert!(session.state.streams.lock().is_empty());
}
