use super::*;

async fn rejected(path: &Path, port: u16, grant: Value, status: u16) {
    let uri = format!("{ROOT}/{}", server_id(path, port).await);
    let state = get(path, &uri).await;
    post(
        path,
        &uri,
        change(&state, json!([grant]), json!([])),
        status,
    )
    .await;
    assert_eq!(get(path, &uri).await, state);
}

pub(super) async fn validate(path: &Path, ports: [u16; 4]) {
    let mut grant = peer(65, 65);
    grant["endpoint"] = json!("[::ffff:224.0.0.1]:1234");
    rejected(path, ports[1], grant.clone(), 400).await;
    grant.as_object_mut().unwrap().remove("endpoint");
    for range in [
        "10.10.1.1/32",
        "10.10.1.0/31",
        "fd77:3::1/128",
        "fd77:3::/64",
    ] {
        grant["allowed_ips"] = json!([range]);
        rejected(path, ports[1], grant.clone(), 409).await;
    }
    overlapping_sites(path, ports, grant).await;
}

async fn overlapping_sites(path: &Path, ports: [u16; 4], mut grant: Value) {
    grant["allowed_ips"] = json!(["169.254.0.0/15", "169.254.0.5/32"]);
    let uri = format!("{ROOT}/{}", server_id(path, ports[1]).await);
    let state = get(path, &uri).await;
    post(path, &uri, change(&state, json!([grant]), json!([])), 200).await;
    grant["allowed_ips"] = json!(["169.255.0.0/16"]);
    rejected(path, ports[2], grant.clone(), 409).await;
    grant["public_key"] = json!(config::public(66));
    rejected(path, ports[1], grant, 409).await;
}

#[tokio::test]
async fn ipv6_listener_rejects_unreachable_and_synthetic_endpoints() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = control_path(directory.path());
    let addr = UdpSocket::bind("[::1]:0")?.local_addr()?;
    let mut hub = raw_server(addr.port(), 1);
    hub["address"] = json!(addr.to_string());
    let mut config = json!([
        {"clash_api_path":path,"secret":SECRET,"management_api":true}, hub,
        {"dns_group":"fake","dns_servers":"system","fake_ip":{"ipv6_range":"fd18::/64"}}
    ]);
    let (_server, file) = support::start(&config)?;
    discover(&path).await;
    for endpoint in ["127.0.0.1:51820", "[fd18::10]:51820"] {
        let mut grant = peer(58, 58);
        grant["endpoint"] = json!(endpoint);
        rejected(&path, addr.port(), grant, 400).await;
    }
    config[2]["fake_ip"]["ipv6_range"] = json!("fd19::/64");
    verify_reload_guard(&path, addr.port(), file.path(), config).await
}

async fn verify_reload_guard(path: &Path, port: u16, file: &Path, config: Value) -> io::Result<()> {
    let uri = format!("{ROOT}/{}", server_id(path, port).await);
    let mut grant = peer(58, 58);
    grant["endpoint"] = json!("[fd19::10]:51820");
    let batch = change(&get(path, &uri).await, json!([grant]), json!([]));
    let state = post(path, &uri, batch, 200).await;
    std::fs::write(file, config.to_string())?;
    let version = json!({"epoch":state["epoch"],"generation":state["generation"]});
    post(path, "/v1/runtime/reload", version, 422).await;
    assert_eq!(get(path, &uri).await, state);
    Ok(())
}

#[tokio::test]
async fn mixed_servers_reject_a_static_peer_covering_its_own_link_local() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = control_path(directory.path());
    let sockets: [_; 2] = std::array::from_fn(|_| UdpSocket::bind("127.0.0.1:0").unwrap());
    let [raw, flow] = sockets.each_ref().map(|s| s.local_addr().unwrap().port());
    let mut config = json!([
        {"clash_api_path":path,"secret":SECRET,"management_api":true},
        raw_server(raw,1),server(flow,true)
    ]);
    drop(sockets);
    let (_server, file) = support::start(&config)?;
    let listing = discover(&path).await;
    assert_eq!(listing["servers"].as_array().unwrap().len(), 2);
    let mut site = install(&path, raw, 1).await;
    config[1]["protocol"]["addresses"] = json!(["fe80::1/128"]);
    config[1]["protocol"]["peers"] =
        json!([{"public_key":config::public(65),"allowed_ips":["fe80::/64"]}]);
    reject_config(&path, file.path(), &config, &listing).await?;
    site.ping().await;
    Ok(())
}

async fn reject_config(
    path: &Path,
    file: &Path,
    config: &Value,
    listing: &Value,
) -> io::Result<()> {
    let version = json!({"epoch":listing["epoch"],"generation":listing["generation"]});
    std::fs::write(file, config.to_string())?;
    post(path, "/v1/runtime/reload", version, 422).await;
    Ok(())
}

async fn dormant(path: &Path, port: u16, n: u8) -> Site {
    let mut site = Site::new(port, n, 68).await;
    site.tunnel = tunnel(68, n == 8);
    let mut grant = site.grant(68);
    grant["persistent_keepalive"] = json!(0);
    grant["peer_id"] = json!("dormant");
    let uri = format!("{ROOT}/{}", server_id(path, port).await);
    let state = get(path, &uri).await;
    post(path, &uri, change(&state, json!([grant]), json!([])), 200).await;
    site
}

pub(super) async fn queued(path: &Path, ports: [u16; 4], source: &mut Site, survivor: &mut Site) {
    let index = usize::from(source.site);
    let mut target = dormant(path, ports[index], if index == 1 { 7 } else { 8 }).await;
    let destination = format!("fd{}::42", target.site);
    let sender = server_id(path, ports[index - 1]).await;
    let before = stats(path, &sender).await;
    source.send(&packet(source.site, &destination, 253)).await;
    // The initiation is proof that the plaintext reached the provider queue.
    timeout(Duration::from_secs(3), target.socket.peek(&mut [0; 4096]))
        .await
        .unwrap()
        .unwrap();
    revoke(path, ports[index - 1], source).await;
    let after = stats(path, &sender).await;
    assert_eq!(
        traffic::bytes(&after, "uplink_bytes"),
        traffic::bytes(&before, "uplink_bytes") + 48
    );
    // Respond only now. The first delivered packet must belong to the surviving peer.
    transit(survivor, &mut target).await;
    verify_delivery(path, ports[index]).await;
}

async fn verify_delivery(path: &Path, port: u16) {
    let id = server_id(path, port).await;
    let query = json!({"group_by":"detail","filter":{"server_id":id,"peer_id":"dormant"}});
    let page = post(path, "/v1/traffic", query, 200).await;
    assert_eq!(page["rows"].as_array().unwrap().len(), 1);
    assert_eq!(page["rows"][0]["downlink_bytes"], "48");
    assert_eq!(page["rows"][0]["uplink_bytes"], "0");
}

pub(super) async fn accounting(path: &Path, ports: [u16; 4], a: &mut Site, c: &mut Site) {
    transit(a, c).await;
    lan(c, a).await;
    for (port, up, down) in [(ports[0], 96, 72), (ports[2], 72, 96)] {
        let row = stats(path, &server_id(path, port).await).await;
        assert_eq!(traffic::bytes(&row, "uplink_bytes"), up);
        assert_eq!(traffic::bytes(&row, "downlink_bytes"), down);
    }
    let query = json!({"group_by":"subject","filter":{"subject_id":"account"}});
    let page = post(path, "/v1/traffic", query, 200).await;
    assert_eq!(page["rows"].as_array().unwrap().len(), 1);
    for field in ["uplink_bytes", "downlink_bytes"] {
        assert_eq!(traffic::bytes(&page["rows"][0], field), 4 * 48 + 48 + 24);
    }
}

pub(super) async fn reload(path: &Path, port: u16) {
    let id = server_id(path, port).await;
    let uri = format!("{ROOT}/{id}");
    let state = get(path, &uri).await;
    let before = stats(path, &id).await;
    let version = json!({"epoch":state["epoch"],"generation":state["generation"]});
    post(path, "/v1/runtime/reload", version.clone(), 200).await;
    post(path, "/v1/traffic", version, 409).await;
    let current = get(path, &uri).await;
    assert_eq!(current["peers"], state["peers"]);
    let mut reconnected = Site::new(port, 2, 42).await;
    reconnected.ping().await;
    let after = stats(path, &id).await;
    assert_eq!(before["id"], after["id"]);
    assert_delta(&before, &after, 48);
    assert_eq!(current["revision"], state["revision"]);
    let stale = change(&state, json!([]), json!([config::public(42)]));
    post(path, &uri, stale, 409).await;
}

fn assert_delta(before: &Value, after: &Value, delta: u64) {
    for field in ["uplink_bytes", "downlink_bytes"] {
        assert_eq!(
            traffic::bytes(after, field),
            traffic::bytes(before, field) + delta
        );
    }
}

pub(super) async fn continuous(path: &Path, ports: [u16; 4], site: &mut Site) {
    let finished = tokio_util::sync::CancellationToken::new();
    let changes = async {
        simultaneous(path, ports).await;
        finished.cancel();
    };
    let id = server_id(path, ports[3]).await;
    let before = stats(path, &id).await;
    let mut count = 0;
    let traffic = async {
        while !finished.is_cancelled() {
            site.ping().await;
            count += 1;
            assert_delta(&before, &stats(path, &id).await, count * 48);
        }
    };
    tokio::join!(biased; traffic,changes);
    site.ping().await;
    assert_delta(&before, &stats(path, &id).await, (count + 1) * 48);
}
