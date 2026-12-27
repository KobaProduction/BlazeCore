use super::*;
pub(super) async fn shared() {
    for stop in ["3", "-1"] {
        check_negotiated_padding(stop).await;
    }
}

async fn check_negotiated_padding(stop: &str) {
    let handler = handler(PoolOptions::default());
    let (dialer, mut peers) = dialer(1);
    let mut stream = connect(&handler, &dialer).await;
    let mut peer = Peer::new(peers.recv().await.unwrap()).await;
    peer.opened(1).await;
    let scheme = format!("stop={stop}\n0=41-41\n1=70000-70000");
    peer.send(Command::UpdatePaddingScheme, 0, scheme.as_bytes())
        .await;
    peer.send(Command::UpdatePaddingScheme, 0, b"stop=invalid")
        .await;
    peer.send(Command::Psh, 1, b"ready").await;
    stream.read_exact(&mut [0; 5]).await.unwrap();
    let next = connect(&handler, &dialer).await;
    assert_session_padding(peers.recv().await.unwrap(), &scheme).await;
    drop((stream, next));
}

async fn assert_session_padding(mut io: tokio::io::DuplexStream, scheme: &str) {
    let mut auth = [0; 34];
    io.read_exact(&mut auth).await.unwrap();
    assert_eq!(u16::from_be_bytes([auth[32], auth[33]]), 41);
    io.read_exact(&mut [0; 41]).await.unwrap();
    let peer = Peer {
        io,
        buffer: BytesMut::new(),
    };
    assert_negotiated_padding_frames(peer, scheme).await;
}

async fn assert_negotiated_padding_frames(mut peer: Peer, scheme: &str) {
    let settings = peer.frame().await;
    assert_eq!(settings.cmd, Command::Settings);
    assert!(
        std::str::from_utf8(&settings.data)
            .unwrap()
            .contains(PaddingFactory::new(scheme.as_bytes()).unwrap().md5())
    );
    assert_eq!(peer.frame().await.cmd, Command::Syn);
    assert_eq!(peer.frame().await.cmd, Command::Psh);
    assert_eq!(peer.frame().await.data.len(), 65535);
    let remainder = peer.frame().await;
    assert_eq!(remainder.cmd, Command::Waste);
    assert!(remainder.data.len() > 1000);
}
