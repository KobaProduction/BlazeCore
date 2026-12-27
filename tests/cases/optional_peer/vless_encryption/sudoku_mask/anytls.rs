use super::*;

pub(super) async fn check_duplex() {
    for transport in [Transport::Raw, Transport::Tls] {
        anytls_case(transport).await;
    }
}

async fn anytls_case(transport: Transport) {
    let (target, _, mut echo_task) = echo().await;
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let (cert, key) = (cert.cert.pem(), cert.signing_key.serialize_pem());
    let server_port = free_port().await;
    let client_port = free_port().await;
    let mut case = Case::new(Kind::BlazeCore, false, transport);
    case.masks[0]["padding_min"] = json!(100);
    let certs = (&cert[..], &key[..]);
    let server = anytls_server(server_port, &case, certs).await;
    let client = anytls_client(client_port, server_port, &case, certs).await;
    check_result(client_port, target, &client, &server).await;
    drop((client, server));
    echo_task.stop().await;
}

async fn check_result(client_port: u16, target: u16, client: &Peer, server: &Peer) {
    let result = timeout(
        Duration::from_secs(30),
        duplex_transfers(client_port, target),
    )
    .await;
    assert!(
        matches!(result, Ok(Ok(()))),
        "{result:?}\n{}",
        pair_logs(client, server)
    );
}

async fn duplex_transfers(client_port: u16, target: u16) -> io::Result<()> {
    for _ in 0..2 {
        duplex_transfer(client_port, target).await?;
    }
    Ok::<_, io::Error>(())
}

async fn duplex_transfer(client_port: u16, target: u16) -> io::Result<()> {
    let mut stream = socks_connect(client_port, target).await?;
    let (mut read, mut write) = stream.split();
    let payload: Vec<_> = (0..2 * 1024 * 1024 + 17).map(|i| (i % 251) as u8).collect();
    tokio::try_join!(
        async {
            write.write_all(&payload).await?;
            write.flush().await
        },
        duplex_read(&mut read, &payload)
    )?;

    Ok(())
}

async fn duplex_read(read: &mut tokio::net::tcp::ReadHalf<'_>, payload: &[u8]) -> io::Result<()> {
    let mut output = vec![0; payload.len()];
    for chunk in output.chunks_mut(4096) {
        read.read_exact(chunk).await?;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(output, payload);
    Ok::<_, io::Error>(())
}

async fn anytls_server(server_port: u16, case: &Case, certs: (&str, &str)) -> Peer {
    let mut server = server_config(Kind::BlazeCore, server_port, "none", false);
    *blazecore_protocol_mut(&mut server, true) = json!({"type":"anytls",
            "users":[{"name":"test","password":"anytls-secret"}]});
    let settings = masked_endpoint((Kind::BlazeCore, server), true, case, certs, 0);
    start(Kind::BlazeCore, server_port, settings).await
}

async fn anytls_client(
    client_port: u16,
    server_port: u16,
    case: &Case,
    certs: (&str, &str),
) -> Peer {
    let mut client = client_config(Kind::BlazeCore, client_port, server_port, "none", false);
    *blazecore_protocol_mut(&mut client, false) =
        json!({"type":"anytls","password":"anytls-secret"});
    let settings = masked_endpoint((Kind::BlazeCore, client), false, case, certs, 0);
    start(Kind::BlazeCore, client_port, settings).await
}
