use super::*;
use crate::{
    address::{Address, NetLocation, ResolvedLocation},
    h2mux::{H2MuxClientSession, H2MuxOptions, MUX_DESTINATION_HOST, MUX_DESTINATION_PORT},
    tcp::tcp_handler::TcpClientHandler,
    vless::vless_client_handler::VlessTcpClientHandler,
};
pub(super) async fn multiplex(mode: &str) {
    let (encryption, decryption) = fixture_settings(mode, true, &[64]);
    let client = client(&encryption);
    let port = port().await;
    let mut listeners = listen(json!({
        "address": format!("0.0.0.0:{port}"),
        "protocol": {"type": "vless", "user_id": UUID, "decryption": decryption},
    }))
    .await;
    let (target, mut target_task) = echo().await;
    let target = NetLocation::new(Address::Ipv4(std::net::Ipv4Addr::LOCALHOST), target);
    for padding in [false, true] {
        timeout(LIMIT, concurrent(&client, &target, port, padding))
            .await
            .unwrap_or_else(|error| panic!("{mode}, padding={padding}: {error}"));
    }
    listeners.stop().await;
    target_task.stop().await;
}

fn client(encryption: &str) -> VlessTcpClientHandler {
    VlessTcpClientHandler::new(
        UUID,
        true,
        Some(ClientEncryption::new(encryption).unwrap()),
        false,
    )
    .unwrap()
}
async fn session(client: &VlessTcpClientHandler, port: u16, padding: bool) -> H2MuxClientSession {
    let socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let carrier = client
        .setup_client_tcp_stream(Box::new(socket), mux_destination())
        .await
        .unwrap()
        .client_stream;
    H2MuxClientSession::new(
        carrier,
        &H2MuxOptions {
            padding,
            ..Default::default()
        },
    )
    .await
    .unwrap()
}

fn mux_destination() -> ResolvedLocation {
    ResolvedLocation::new(NetLocation::new(
        Address::Hostname(MUX_DESTINATION_HOST.into()),
        MUX_DESTINATION_PORT,
    ))
}
async fn concurrent(
    client: &VlessTcpClientHandler,
    target: &NetLocation,
    port: u16,
    padding: bool,
) {
    let mut session = session(client, port, padding).await;
    let mut streams = Vec::new();
    for _ in 0..16 {
        streams.push(session.open_tcp(target).await.unwrap());
    }
    assert_eq!(session.active_streams(), 16);
    let mut tasks = JoinSet::new();
    for (id, stream) in streams.into_iter().enumerate() {
        tasks.spawn(exchange(id, stream));
    }
    while let Some(result) = tasks.join_next().await {
        result.unwrap();
    }
    assert_eq!(session.active_streams(), 0);
}
async fn exchange(id: usize, mut stream: Box<dyn AsyncStream>) {
    let data: Vec<_> = (0..131072).map(|n| ((n + id) % 251) as u8).collect();
    let (mut read, mut write) = tokio::io::split(&mut stream);
    let mut reply = vec![0; data.len()];
    let ((), ()) = tokio::join!(
        async {
            for chunk in data.chunks(8192) {
                write.write_all(chunk).await.unwrap();
            }
            write.flush().await.unwrap();
        },
        async {
            read.read_exact(&mut reply).await.unwrap();
        },
    );
    assert_eq!(reply, data);
    stream.shutdown().await.unwrap();
}
