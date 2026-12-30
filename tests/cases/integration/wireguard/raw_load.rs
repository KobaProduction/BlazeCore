//! Opt-in measurement of a working route while other peers change on the same socket.
use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::time::Instant;

fn batch(count: u32, generation: u8) -> Vec<Value> {
    (0..count)
        .map(|id| {
            let mut secret = [generation; 32];
            secret[1..5].copy_from_slice(&id.to_le_bytes());
            let key = PublicKey::from(&StaticSecret::from(secret));
            json!({"public_key":STANDARD.encode(key.as_bytes()),
            "allowed_ips":[format!("172.20.{}.{}/32",id/256,id%256)],
            "peer_id":format!("bench-{id}")})
        })
        .collect()
}

async fn rotate_others(path: &Path, uri: &str, old: &[Value], next: &[Value]) {
    let keys: Vec<_> = old.iter().map(|p| &p["public_key"]).collect();
    let state = get(path, uri).await;
    post(path, uri, change(&state, json!(next), json!(keys)), 200).await;
}

async fn measure(path: &Path, port: u16, site: &mut Site, count: u32) {
    let uri = format!("{ROOT}/{}", server_id(path, port).await);
    let first = batch(count, 101);
    let second = batch(count, 102);
    rotate_others(path, &uri, &[], &first).await;
    let stop = tokio_util::sync::CancellationToken::new();
    let change = async {
        rotate_others(path, &uri, &first, &second).await;
        stop.cancel();
    };
    let (result, ()) = tokio::join!(biased; probe(site,&stop),change);
    eprintln!(
        "raw_ip site={} peers={count} samples={} worst_rtt={:?}",
        site.site, result.0, result.1
    );
    site.ping().await;
    rotate_others(path, &uri, &second, &[]).await;
}

async fn probe(site: &mut Site, stop: &tokio_util::sync::CancellationToken) -> (usize, Duration) {
    let mut count = 0;
    let mut worst = Duration::ZERO;
    while !stop.is_cancelled() {
        let start = Instant::now();
        site.ping().await;
        count += 1;
        worst = worst.max(start.elapsed());
        tokio::time::sleep(Duration::from_millis(12)).await;
    }
    (count, worst)
}

#[tokio::test]
#[ignore = "large live peer rotation measurement"]
async fn bulk_rotation_preserves_established_neighbor() -> io::Result<()> {
    for n in [1, 3] {
        let directory = tempfile::tempdir()?;
        let path = control_path(directory.path());
        let port = UdpSocket::bind("127.0.0.1:0")?.local_addr()?.port();
        let _server = support::start(&json!([
            {"clash_api_path":path,"secret":SECRET,"management_api":true},raw_server(port,n)
        ]))?;
        discover(&path).await;
        let mut site = install(&path, port, n).await;
        // The established peer owns three of the router's 4096 prefixes.
        for count in [1, 1000, 4093] {
            measure(&path, port, &mut site, count).await;
        }
    }
    Ok(())
}

#[tokio::test]
async fn endpoint_keepalive_initiates_without_client_traffic() -> io::Result<()> {
    for n in [1, 3] {
        let directory = tempfile::tempdir()?;
        let path = control_path(directory.path());
        let port = UdpSocket::bind("127.0.0.1:0")?.local_addr()?.port();
        let _server = support::start(&json!([
            {"clash_api_path":path,"secret":SECRET,"management_api":true},raw_server(port,n)
        ]))?;
        discover(&path).await;
        let site = Site::new(port, n, 42).await;
        let mut grant = site.grant(42);
        grant["persistent_keepalive"] = json!(1);
        let uri = format!("{ROOT}/{}", server_id(&path, port).await);
        let state = get(&path, &uri).await;
        post(&path, &uri, change(&state, json!([grant]), json!([])), 200).await;
        let size = timeout(Duration::from_secs(5), site.socket.recv(&mut [0; 4096])).await??;
        assert!(size >= 148);
    }
    Ok(())
}
