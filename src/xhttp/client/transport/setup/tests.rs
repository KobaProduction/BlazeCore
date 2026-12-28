use super::*;

#[test]
fn carrier_setup_only_retries_network_errors() {
    use io::ErrorKind::*;
    for kind in [UnexpectedEof, ConnectionReset, BrokenPipe, TimedOut] {
        assert!(retryable(&kind.into()));
    }
    for kind in [
        InvalidData,
        InvalidInput,
        PermissionDenied,
        OutOfMemory,
        Interrupted,
    ] {
        assert!(!retryable(&kind.into()));
    }
    let rejection = h2::Error::from(h2::Reason::PROTOCOL_ERROR);
    assert!(!retryable(&io::Error::other(rejection)));
    assert!(!retryable(&io::Error::other("broken pipe")));
}

#[tokio::test]
async fn h2_preface_failure_keeps_typed_network_error() {
    let (client, peer) = tokio::io::duplex(128);
    drop(peer);
    let Err(error) = h2::client::handshake(client).await else {
        panic!("HTTP/2 preface succeeded after the peer closed");
    };
    assert!(retryable(&io::Error::other(error)));
}

const SETTINGS: &[u8] = &[0, 0, 0, 4, 0, 0, 0, 0, 0];

async fn before_pong(frames: &[u8], close: bool) -> io::Error {
    let (client, mut peer) = tokio::io::duplex(4096);
    peer.write_all(frames).await.unwrap();
    if close {
        peer.shutdown().await.unwrap();
    }
    let setup = Carrier::tcp(Box::new(client), XhttpVersion::H2, 8192);
    let Err(error) = tokio::time::timeout(Duration::from_secs(2), setup)
        .await
        .unwrap()
    else {
        panic!("HTTP/2 became ready without PONG");
    };
    error
}

#[tokio::test]
async fn h2_setup_distinguishes_eof_from_peer_goaway() {
    assert!(retryable(&before_pong(SETTINGS, true).await));
    for reason in [0, 1] {
        let goaway = [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, reason];
        let frames = [SETTINGS, &goaway].concat();
        let error = before_pong(&frames, false).await;
        assert!(!retryable(&error), "{error:?}");
    }
}

#[tokio::test]
async fn invalid_settings_before_pong_are_terminal() {
    let invalid_stream = [0, 0, 0, 4, 0, 0, 0, 0, 1];
    let error = before_pong(&invalid_stream, false).await;
    assert!(!retryable(&error), "{error:?}");
}
