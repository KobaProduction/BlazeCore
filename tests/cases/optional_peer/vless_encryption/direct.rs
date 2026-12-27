use super::*;

fn trace_case(peer: Kind, options: &DirectOptions, transport: Transport, mode: &str) {
    let DirectOptions { peer_client, tls12 } = options;
    eprintln!(
        "inner TLS: {peer:?}, peer_client={peer_client}, {transport:?}, {mode}, tls12={tls12}"
    );
}
pub(super) async fn direct_case(
    peer: Kind,
    options: DirectOptions,
    transport: Transport,
    mode: &str,
) {
    trace_case(peer, &options, transport, mode);
    let DirectOptions { peer_client, tls12 } = options;
    let (encryption, decryption, _) = credentials(mode, &["mlkem768"]);
    let (server_kind, client_kind) = peer_roles(peer, peer_client);
    let (target, connector, mut target_task) = tls_echo(tls12).await;
    let (cert, key) = generate_cover();
    let cover = cover_for(&cert, &key, target);
    let (server_port, server) = direct_server(server_kind, &decryption, transport, cover).await;
    let (tap_port, captures, mut tap_task) = tap(server_port).await;
    let (client_port, client) =
        direct_client(client_kind, tap_port, &encryption, transport, cover).await;
    let direct = !tls12 && matches!(transport, Transport::Raw);
    let transfer = transfer(&client, &server, &captures, direct);
    validate(transfer, client_port, target, &connector).await;
    assert_switch(if peer_client { &server } else { &client }, tls12);
    drop((client, server));
    tap_task.stop().await;
    target_task.stop().await;
}

fn generate_cover() -> (String, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    (cert.cert.pem(), cert.signing_key.serialize_pem())
}

pub(super) async fn direct_transports(peer: Kind, client: bool) {
    for transport in [Transport::Raw, Transport::Tls, Transport::Websocket] {
        for mode in ["native", "random"] {
            direct_case(
                peer,
                DirectOptions {
                    peer_client: client,
                    tls12: false,
                },
                transport,
                mode,
            )
            .await;
        }
    }
}

struct Transfer<'a> {
    client: &'a Peer,
    server: &'a Peer,
    captures: &'a Captures,
    measure_direct: bool,
}
impl Transfer<'_> {
    async fn exchange(
        &self,
        tls: &mut tokio_rustls::client::TlsStream<TcpStream>,
    ) -> io::Result<()> {
        // Reference Vision only switches on a complete record in one read.
        // Small warm-up records avoid its 8 KiB read boundary before measuring DIRECT.
        for (round, size) in [64, 64, 8192].into_iter().enumerate() {
            let before = self.captures.lock().unwrap().last().unwrap().len();
            let data = vec![42 + round as u8; size];
            tls.write_all(&data).await?;
            tls.flush().await?;
            let mut response = vec![0; data.len()];
            tls.read_exact(&mut response).await?;
            assert_eq!(response, data);
            if self.measure_direct && round == 2 {
                self.check_direct_size(before, data.len());
            }
        }
        Ok(())
    }
    fn check_direct_size(&self, before: usize, payload_size: usize) {
        let after = self.captures.lock().unwrap().last().unwrap().len();
        assert_eq!(
            after - before,
            payload_size + 22,
            "DIRECT must remove native records, including in random mode\n{}",
            pair_logs(self.client, self.server)
        );
    }
}

async fn direct_server(
    server_kind: Kind,
    decryption: &str,
    transport: Transport,
    cover: Cover<'_>,
) -> (u16, Peer) {
    let server_port = free_port().await;
    let server = start(
        server_kind,
        server_port,
        wrap(
            server_kind,
            server_config(server_kind, server_port, decryption, true),
            true,
            transport,
            cover,
        ),
    )
    .await;
    (server_port, server)
}
async fn direct_client(
    client_kind: Kind,
    tap_port: u16,
    encryption: &str,
    transport: Transport,
    cover: Cover<'_>,
) -> (u16, Peer) {
    let client_port = free_port().await;
    let client = start(
        client_kind,
        client_port,
        wrap(
            client_kind,
            client_config(client_kind, client_port, tap_port, encryption, true),
            false,
            transport,
            cover,
        ),
    )
    .await;
    (client_port, client)
}
async fn validate(
    transfer: Transfer<'_>,
    client_port: u16,
    target: u16,
    connector: &tokio_rustls::TlsConnector,
) {
    let result = timeout(
        LIMIT,
        run_exchanges(&transfer, client_port, target, connector),
    )
    .await;
    if !matches!(result, Ok(Ok(()))) {
        panic!(
            "{result:?}\n{}",
            pair_logs(transfer.client, transfer.server)
        );
    }
}
fn assert_switch(blazecore: &Peer, tls12: bool) {
    blazecore.assert_handshakes(&["fresh", "resumed"]);
    for direction in ["READ", "WRITE"] {
        assert_eq!(
            blazecore.logs().contains(&format!(
                "VISION {direction}: Switching to direct copy mode"
            )),
            !tls12,
            "{}",
            blazecore.logs()
        );
    }
}

fn cover_for<'a>(cert: &'a str, key: &'a str, cover_port: u16) -> Cover<'a> {
    Cover {
        cert,
        key,
        cover_port,
    }
}
fn transfer<'a>(
    client: &'a Peer,
    server: &'a Peer,
    captures: &'a Captures,
    measure_direct: bool,
) -> Transfer<'a> {
    Transfer {
        client,
        server,
        captures,
        measure_direct,
    }
}

async fn run_exchanges(
    transfer: &Transfer<'_>,
    client_port: u16,
    target: u16,
    connector: &tokio_rustls::TlsConnector,
) -> std::io::Result<()> {
    for _ in 0..2 {
        let socket = socks_connect(client_port, target).await?;
        let mut tls = connector
            .connect("localhost".try_into().unwrap(), socket)
            .await?;
        transfer.exchange(&mut tls).await?;
        // WebSocket and Mihomo's masked native wrapper can close both transport halves.
        tls.get_mut().1.send_close_notify();
        tls.flush().await?;
        assert_eq!(tls.read(&mut [0]).await?, 0, "data after TLS close");
    }
    Ok::<_, io::Error>(())
}
