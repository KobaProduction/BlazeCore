use super::*;
use blazecore_test_support::test_servers::{
    TestServer, start_tcp_stream_echo_server, start_udp_response_server,
};
use blazecore_test_support::vless::{
    VlessUdpClient, XUDP_OPTION_DATA, XUDP_STATUS_NEW, XudpClient, XudpFrame,
};
fn udp_response(payload: &[u8], _: SocketAddr) -> Vec<u8> {
    if payload == b"empty reply" {
        vec![]
    } else {
        payload.to_vec()
    }
}
async fn ipv6(tcp_port: u16, udp_port: u16) -> Option<(TestServer, TestServer)> {
    // Separate listeners serve either localhost address without requiring dual-stack sockets.
    match TcpListener::bind("[::1]:0").await {
        Ok(_probe) => Some((
            start_tcp_stream_echo_server("::1", tcp_port).await.unwrap(),
            start_udp_response_server("::1", udp_port, udp_response)
                .await
                .unwrap(),
        )),
        Err(error) => {
            eprintln!("IPv6 loopback unavailable; skipping IPv6 cases: {error}");
            None
        }
    }
}
pub(super) async fn exercise() {
    let udp = start_udp_response_server("0.0.0.0", 0, udp_response)
        .await
        .unwrap();
    let (tcp_port, mut target) = echo().await;
    let udp_port = udp.local_addr().port();
    let ipv6 = ipv6(tcp_port, udp_port).await;
    let tcp = destinations(tcp_port, ipv6.as_ref().map(|(tcp, _)| tcp.local_addr()));
    let udp = destinations(udp_port, ipv6.as_ref().map(|(_, udp)| udp.local_addr()));
    for mode in [Mode::Plain, Mode::Native, Mode::NativeVision] {
        exercise_mode(mode, &tcp, &udp).await;
    }
    target.stop().await;
}

#[derive(Clone, Copy)]
enum Mode {
    Plain,
    Native,
    NativeVision,
}
async fn exercise_mode(mode: Mode, tcp: &[VlessDestination], udp: &[VlessDestination]) {
    let native = !matches!(mode, Mode::Plain);
    let vision = matches!(mode, Mode::NativeVision);
    let (encryption, decryption) = fixture_settings("random", true, &[32]);
    let client = ClientEncryption::new(&encryption).unwrap();
    let port = port().await;
    let decryption = if native { decryption.as_str() } else { "none" };
    let config = address_config(port, decryption, vision);
    let mut listeners = listen(config).await;
    let connection = Connection {
        port,
        client: native.then_some(&client),
    };
    let tcp = if vision { &[][..] } else { tcp };
    timeout(LIMIT, connection.roundtrip(tcp, udp))
        .await
        .unwrap_or_else(|e| panic!("native={native}, vision={vision}: {e}"));
    listeners.stop().await;
}

fn address_config(port: u16, decryption: &str, vision: bool) -> serde_json::Value {
    json!({
        "address":format!("0.0.0.0:{port}"),
        "protocol":{"type":"vless","user_id":UUID,"udp_enabled":true,
            "decryption":decryption,"vision":vision}
    })
}
fn destinations(port: u16, ipv6: Option<SocketAddr>) -> Vec<VlessDestination> {
    let mut destinations = vec![
        VlessDestination::Ip(SocketAddr::from(([127, 0, 0, 1], port))),
        VlessDestination::Domain("localhost".into(), port),
    ];
    if let Some(address) = ipv6 {
        destinations.push(VlessDestination::Ip(address));
    }
    destinations
}
struct Connection<'a> {
    port: u16,
    client: Option<&'a ClientEncryption>,
}
impl Connection<'_> {
    async fn connect(&self) -> Box<dyn AsyncStream> {
        let socket = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        match self.client {
            Some(client) => Box::new(client.handshake(socket).await.unwrap()),
            None => Box::new(socket),
        }
    }
    async fn roundtrip(&self, tcp: &[VlessDestination], udp: &[VlessDestination]) {
        for _ in 0..2 {
            for destination in tcp {
                self.tcp(destination).await;
            }
            for destination in udp {
                self.udp(destination.clone()).await;
            }
        }
    }
    async fn tcp(&self, destination: &VlessDestination) {
        let mut stream = self.connect().await;
        let mut request = encode_vless_udp_request(parse_uuid(UUID).unwrap(), destination).unwrap();
        request[18] = 1;
        stream.write_all(&request).await.unwrap();
        stream.write_all(b"address roundtrip").await.unwrap();
        stream.flush().await.unwrap();
        let mut reply = [0; 19];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply[..2], &[0, 0]);
        assert_eq!(&reply[2..], b"address roundtrip");
    }
    async fn udp(&self, destination: VlessDestination) {
        let stream = self.connect().await;
        let mut udp =
            VlessUdpClient::connect(stream, parse_uuid(UUID).unwrap(), destination.clone())
                .await
                .unwrap();
        let nonempty = b"nonempty after empty".as_slice();
        for (payload, expected) in [
            (b"empty reply".as_slice(), b"".as_slice()),
            (nonempty, nonempty),
        ] {
            udp.send_packet(payload).await.unwrap();
            let reply = udp.recv_packet(LIMIT).await.unwrap();
            assert_eq!(reply, expected);
        }
        self.xudp(destination).await;
    }
    async fn xudp(&self, destination: VlessDestination) {
        let mut xudp = XudpClient::connect(self.connect().await, parse_uuid(UUID).unwrap())
            .await
            .unwrap();
        xudp.send_frame(&XudpFrame {
            session_id: 17,
            status: XUDP_STATUS_NEW,
            options: XUDP_OPTION_DATA,
            destination: Some(destination),
            payload: Some(b"xudp address".to_vec()),
        })
        .await
        .unwrap();
        let reply = xudp.recv_frame(LIMIT).await.unwrap();
        assert_eq!(reply.session_id, 17);
        assert_eq!(reply.payload.unwrap(), b"xudp address");
    }
}
