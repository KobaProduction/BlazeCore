use super::*;

pub(super) async fn mixed_pool() {
    let (prefix_port, prefix) = start_prefix().await;
    let (target, _, mut echo_task) = echo().await;
    let client_port = free_port().await;
    let mut peers = Vec::new();
    let mut taps = Vec::new();
    let mut pool = Vec::new();
    for (index, xhttp) in [false, true].into_iter().enumerate() {
        let (peer, hop, tap) = start_hop(index, xhttp, client_port).await;
        peers.push(peer);
        pool.push(hop);
        taps.push(tap);
    }
    let client = start_pool_client(client_port, prefix_port, pool).await;
    verify_pool(client_port, target, &client, &peers).await;
    verify_taps(&taps);
    drop((client, peers, prefix));
    stop_taps(taps).await;
    echo_task.stop().await;
}
async fn stop_taps(taps: Vec<(Captures, Task)>) {
    for (_, mut task) in taps {
        task.stop().await;
    }
}

async fn start_hop(index: usize, xhttp: bool, client_port: u16) -> (Peer, Value, (Captures, Task)) {
    let server_port = free_port().await;
    let mut server = server_config(Kind::BlazeCore, server_port, "none", false);
    let mut client = client_config(Kind::BlazeCore, client_port, server_port, "none", false);
    configure_pool(&mut server, &mut client, xhttp);
    let masks = [json!({"password":format!("pool-{index}"),"ascii":"ascii","padding_min":100})];
    mask_protocol(blazecore_protocol_mut(&mut server, true), &masks);
    mask_protocol(blazecore_protocol_mut(&mut client, false), &masks);
    let peer = start(Kind::BlazeCore, server_port, server).await;
    let (tap_port, captures, task) = tap(server_port).await;
    let mut hop = client[0]["rules"][0]["client_chain"].take();
    hop["address"] = json!(format!("127.0.0.1:{tap_port}"));
    (peer, hop, (captures, task))
}

async fn start_pool_client(client_port: u16, prefix_port: u16, pool: Vec<Value>) -> Peer {
    start(
        Kind::BlazeCore,
        client_port,
        json!([{
            "address":format!("0.0.0.0:{client_port}"), "protocol":{"type":"socks"},
            "rules":[{"masks":"0.0.0.0/0","action":"allow","client_chain":[
                {"address":format!("127.0.0.1:{prefix_port}"),"protocol":{"type":"socks"}},
                {"pool":pool}
            ]}]
        }]),
    )
    .await
}

async fn start_prefix() -> (u16, Peer) {
    let prefix_port = free_port().await;
    let prefix = start(
        Kind::BlazeCore,
        prefix_port,
        json!([{
            "address":format!("0.0.0.0:{prefix_port}"),"protocol":{"type":"socks"}
        }]),
    )
    .await;
    (prefix_port, prefix)
}

fn configure_pool(server: &mut Value, client: &mut Value, xhttp: bool) {
    if xhttp {
        for (config, is_server) in [(&mut *server, true), (&mut *client, false)] {
            let protocol = blazecore_protocol_mut(config, is_server);
            let inner = protocol.take();
            *protocol = json!({"type":"xhttp","http_version":"h2","mode":"stream-one",
                    "path":"/pooled", "protocol":inner});
        }
        blazecore_protocol_mut(client, false)["xmux"] = json!({"maxConnections": 1});
    } else {
        blazecore_protocol_mut(client, false)["h2mux"] =
            json!({"max_connections":1,"min_streams":8,"padding":true});
    }
}

fn verify_taps(taps: &[(Captures, Task)]) {
    for (index, (captures, _)) in taps.iter().enumerate() {
        let captures = captures.lock().unwrap();
        let active: Vec<_> = captures.iter().filter(|bytes| !bytes.is_empty()).collect();
        // Eight round-robin sessions: H2MUX uses each supplied transport; H2 reuses one.
        assert_eq!(active.len(), if index == 0 { 4 } else { 1 }, "pool {index}");
        assert!(active.iter().all(|bytes| {
            bytes
                .iter()
                .all(|b| *b == b'\n' || (0x20..=0x7e).contains(b))
        }));
    }
}

async fn verify_pool(client_port: u16, target: u16, client: &Peer, peers: &[Peer]) {
    let result = timeout(Duration::from_secs(30), async {
        for _ in 0..8 {
            let mut stream = socks_connect(client_port, target).await?;
            transfer(&mut stream).await?;
        }
        Ok::<_, io::Error>(())
    })
    .await;
    assert!(
        matches!(result, Ok(Ok(()))),
        "{result:?}\n{}\n{}\n{}",
        client.logs(),
        peers[0].logs(),
        peers[1].logs()
    );
}
