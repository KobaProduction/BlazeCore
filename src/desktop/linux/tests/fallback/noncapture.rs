use super::*;
pub(super) async fn noncapture() -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    track_native_replies()?;
    let native = native_udp_with_replies().await?;
    let mut session = activate_noncapture_session(&resources).await?;
    remove_native_defaults([true; 2])?;
    add_noncapture_probe_rules()?;
    let before = redirect_counts(&session).await?;
    check_families(&session).await?;
    for (client, _) in native {
        let _ = client.send(b"retained-native").await;
    }
    assert_noncapture_counters(&session).await?;
    assert_eq!(redirect_counts(&session).await?, before);
    session.reconcile().await?;
    session.close().await?;
    run("nft", &["delete", "table", "inet", "fallback_probe"])?;
    restore_native_defaults([true; 2])?;
    Ok(())
}

fn track_native_replies() -> io::Result<()> {
    run("nft", &["add", "table", "inet", "fallback_probe"])?;
    run(
        "nft",
        &[
            "add",
            "chain",
            "inet",
            "fallback_probe",
            "tracker",
            "{ type filter hook output priority -200; }",
        ],
    )?;
    track_established()?;
    Ok(())
}

async fn native_udp_with_replies() -> io::Result<Vec<(UdpSocket, UdpSocket)>> {
    let mut native = native_unreplied_udp().await?;
    let replied = native_unreplied_udp().await?;
    for (client, peer) in &replied {
        peer.send_to(b"native-reply", client.local_addr()?).await?;
        let mut bytes = [0; 32];
        let length =
            tokio::time::timeout(Duration::from_secs(3), client.recv(&mut bytes)).await??;
        assert_eq!(&bytes[..length], b"native-reply");
    }
    native.extend(replied);
    Ok(native)
}

async fn activate_noncapture_session(resources: &Arc<ResourceScope>) -> io::Result<Session> {
    let mut config = configuration(true);
    config.route_address = vec![
        "198.51.100.0/24".parse().unwrap(),
        "fd00:2::/64".parse().unwrap(),
    ];
    config.route_exclude_address = vec![
        "198.51.100.3/32".parse().unwrap(),
        "fd00:2::3/128".parse().unwrap(),
    ];
    let mut session = Session::prepare(
        Spec::from_configs(&[crate::config::Config::TunServer(config)])?.unwrap(),
        resources,
    )
    .await?;
    session.prepare_network().await?;
    session.activate().await?;
    Ok(session)
}

fn add_noncapture_probe_rules() -> io::Result<()> {
    run(
        "nft",
        &[
            "add",
            "chain",
            "inet",
            "fallback_probe",
            "egress",
            "{ type filter hook postrouting priority 1; }",
        ],
    )?;
    count_egress()?;
    add_untracked()?;
    skip_tracking()?;
    Ok(())
}

async fn exercise_noncapture(
    session: &Session,
    bind: &str,
    addresses: [&str; 3],
) -> io::Result<()> {
    let capture = session.record.spec.linux.capture_mark;
    for (address, port, mark) in [
        (addresses[1], 30002, 0),
        (addresses[2], 30002, 0),
        (addresses[1], 30002, capture),
        (addresses[2], 30002, capture),
        (addresses[0], 30003, 0),
        (addresses[0], 30003, capture),
        (addresses[0], 30002, capture | 7),
        (addresses[0], 30002, 7),
        (addresses[0], 30002, session.record.spec.linux.bypass_mark),
    ] {
        check_marked(bind, address, port, mark).await?;
    }
    check_device_bound(bind, addresses[0]).await?;
    Ok(())
}

async fn assert_noncapture_counters(session: &Session) -> io::Result<()> {
    check_egress_counter()?;
    let listing = firewall_listing(session).await?;
    let dropped = uncaptured_egress_count(&listing);
    assert!(
        dropped >= 16,
        "noncapture cases did not reach the egress guard: {dropped}"
    );
    Ok(())
}

fn uncaptured_egress_count(listing: &serde_json::Value) -> u64 {
    listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|entry| entry.get("rule"))
        .find(|rule| {
            rule["comment"]
                .as_str()
                .is_some_and(|comment| comment.ends_with(":uncaptured-egress"))
        })
        .unwrap()["expr"][1]["counter"]["packets"]
        .as_u64()
        .unwrap()
}

async fn check_families(session: &Session) -> io::Result<()> {
    for (bind, addresses) in [
        ("0.0.0.0:0", ["198.51.100.2", "198.51.100.3", "203.0.113.2"]),
        ("[::]:0", ["fd00:2::2", "fd00:2::3", "fd00:3::2"]),
    ] {
        exercise_noncapture(session, bind, addresses).await?;
    }
    Ok(())
}
fn track_established() -> io::Result<()> {
    run(
        "nft",
        &[
            "add",
            "rule",
            "inet",
            "fallback_probe",
            "tracker",
            "ct",
            "state",
            "established",
            "counter",
        ],
    )?;
    Ok(())
}
fn count_egress() -> io::Result<()> {
    run(
        "nft",
        &[
            "add",
            "rule",
            "inet",
            "fallback_probe",
            "egress",
            "oifname",
            "blazecore0",
            "counter",
        ],
    )?;
    Ok(())
}
fn add_untracked() -> io::Result<()> {
    run(
        "nft",
        &[
            "add",
            "chain",
            "inet",
            "fallback_probe",
            "untracked",
            "{ type filter hook output priority -300; }",
        ],
    )?;
    Ok(())
}
fn skip_tracking() -> io::Result<()> {
    run(
        "nft",
        &[
            "add",
            "rule",
            "inet",
            "fallback_probe",
            "untracked",
            "udp",
            "dport",
            "30003",
            "notrack",
        ],
    )?;
    Ok(())
}
async fn check_marked(bind: &str, address: &str, port: u16, mark: u32) -> io::Result<()> {
    let socket = UdpSocket::bind(bind).await?;
    socket2::SockRef::from(&socket).set_mark(mark)?;
    assert!(
        socket
            .send_to(b"must-not-capture", (address, port))
            .await
            .is_err(),
        "{address}:{port}, mark={mark:#x}"
    );
    Ok(())
}
async fn check_device_bound(bind: &str, address: &str) -> io::Result<()> {
    let socket = UdpSocket::bind(bind).await?;
    socket2::SockRef::from(&socket).bind_device(Some(b"native0"))?;
    let _ = socket.send_to(b"device-bound", (address, 30002)).await;
    let target = SocketAddr::new(address.parse().unwrap(), 0);
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(target),
        socket2::Type::RAW,
        Some(socket2::Protocol::from(253)),
    )?;
    assert!(socket.send_to(b"unsupported", &target.into()).is_err());
    Ok(())
}
fn check_egress_counter() -> io::Result<()> {
    let listing: serde_json::Value = serde_json::from_str(&run(
        "nft",
        &["-j", "list", "chain", "inet", "fallback_probe", "egress"],
    )?)?;
    let count = listing["nftables"]
        .as_array()
        .unwrap()
        .iter()
        .find_map(|entry| entry.get("rule"))
        .unwrap()["expr"][1]["counter"]["packets"]
        .as_u64()
        .unwrap();
    assert_eq!(count, 0, "unauthorized traffic passed the TUN egress guard");
    Ok(())
}
