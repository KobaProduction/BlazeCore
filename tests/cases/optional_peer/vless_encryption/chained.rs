use super::*;

#[tokio::test]
async fn tls_and_anytls_consumers_survive_backpressure_and_cancelled_streams() {
    for mode in ["native", "xorpub", "random"] {
        for vision in [false, true] {
            for anytls in [false, true] {
                chained_case(mode, Options { vision, anytls }).await;
            }
        }
    }
}

async fn cancel_and_relay(proxy: u16, target: u16) -> std::io::Result<()> {
    // Keep one stream alive while abandoning a different stream with unread data.
    let mut survivor = socks_connect(proxy, target).await?;
    let mut cancelled = socks_connect(proxy, target).await?;
    cancelled.write_all(&vec![31; 128 * 1024]).await?;
    drop(cancelled);
    let payload: Vec<_> = (0..2 * 1024 * 1024 + 17).map(|n| (n % 251) as u8).collect();
    let (read, mut write) = survivor.split();
    tokio::try_join!(
        async {
            for chunk in payload.chunks(16384) {
                write.write_all(chunk).await?;
            }
            write.flush().await
        },
        receive_slowly(read, &payload)
    )?;
    drop(survivor);
    exchange(proxy, target, b"new stream after cancellation").await
}

#[derive(Clone, Copy)]
struct Options {
    vision: bool,
    anytls: bool,
}
async fn start_hop(anytls: bool) -> (u16, Peer) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let hop_port = free_port().await;
    let hop_protocol = if anytls {
        json!({"type":"anytls","users":[{"name":"test","password":"test-password"}]})
    } else {
        json!({"type":"socks"})
    };
    let hop_config = json!([{
        "address":format!("0.0.0.0:{hop_port}"),
        "protocol":{"type":"tls","default_target":{
            "cert":cert.cert.pem(),"key":cert.signing_key.serialize_pem(),"protocol":hop_protocol
        }}
    }]);
    let hop = start(Kind::BlazeCore, hop_port, hop_config).await;
    (hop_port, hop)
}
async fn start_proxy(
    carrier_port: u16,
    hop_port: u16,
    encryption: &str,
    Options { vision, anytls }: Options,
) -> (u16, Peer) {
    let proxy = free_port().await;
    let mut config = client_config(Kind::BlazeCore, proxy, carrier_port, encryption, vision);
    let vless_hop = config[0]["rules"][0]["client_chain"].take();
    let hop_client_protocol = if anytls {
        json!({"type":"anytls","password":"test-password"})
    } else {
        json!({"type":"socks"})
    };
    config[0]["rules"][0]["client_chain"] = json!([vless_hop, {
        "address":format!("127.0.0.1:{hop_port}"),
        "protocol":{"type":"tls","sni_hostname":"localhost","verify":false,"protocol":hop_client_protocol}
    }]);
    let client = start(Kind::BlazeCore, proxy, config).await;
    (proxy, client)
}
async fn assert_streams(proxy: u16, client: &Peer, carrier: &Peer, hop: &Peer) -> Task {
    let (target, _, target_task) = echo().await;
    let result = timeout(Duration::from_secs(30), cancel_and_relay(proxy, target)).await;
    assert!(
        matches!(result, Ok(Ok(()))),
        "{result:?}\n{}\nhop: {}",
        pair_logs(client, carrier),
        hop.logs()
    );
    assert!(
        carrier
            .logs()
            .contains("VLESS encryption server: fresh handshake")
    );
    target_task
}
async fn chained_case(mode: &str, options: Options) {
    let Options { vision, anytls } = options;
    eprintln!("chained: {mode}, vision={vision}, anytls={anytls}");
    let (encryption, decryption, _) = credentials(mode, &["x25519"]);
    let encryption = with_padding_gap(encryption);
    let decryption = with_padding_gap(decryption);
    let (carrier_port, carrier) = start_server(Kind::BlazeCore, &decryption, vision).await;
    let (hop_port, hop) = start_hop(anytls).await;
    let (proxy, client) = start_proxy(carrier_port, hop_port, &encryption, options).await;
    let mut task = assert_streams(proxy, &client, &carrier, &hop).await;
    drop((client, hop, carrier));
    task.stop().await;
}

fn with_padding_gap(setting: String) -> String {
    let gapped = setting.replace(".100-35-35.", ".100-35-35.100-25-25.100-35-35.");
    assert_ne!(gapped, setting, "fixture padding token was not found");
    gapped
}

async fn receive_slowly(
    mut read: tokio::net::tcp::ReadHalf<'_>,
    payload: &[u8],
) -> std::io::Result<()> {
    let mut received = vec![0; payload.len()];
    for chunk in received.chunks_mut(4096) {
        read.read_exact(chunk).await?;
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(received, payload);
    Ok::<_, io::Error>(())
}
