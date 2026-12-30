use super::*;
use awgtun::{
    amnezia::{Amnezia3Config, HeaderConfig, HeaderRange, PaddingConfig},
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use std::net::Ipv6Addr;

#[path = "raw_guards.rs"]
mod guards;
#[path = "raw_load.rs"]
mod load;

fn tunnel(key: u8, awg: bool) -> Tunn {
    let secret = StaticSecret::from([key; 32]);
    let remote = PublicKey::from(&StaticSecret::from([41; 32]));
    if !awg {
        return Tunn::new(secret, remote, Some([43; 32]), None, 1, None);
    }
    let headers = HeaderConfig::new(
        HeaderRange::new(101, 110).unwrap(),
        HeaderRange::new(201, 210).unwrap(),
        HeaderRange::new(301, 301).unwrap(),
        HeaderRange::new(401, 410).unwrap(),
    )
    .unwrap();
    let mut profile = Amnezia3Config::default();
    profile.headers = headers;
    profile.paddings = PaddingConfig::new(12, 12, 12, 12).unwrap();
    profile.mtu = 1408;
    profile.random_trailers = true;
    Tunn::new_with_amnezia3(secret, remote, Some([43; 32]), None, 1, None, profile).unwrap()
}

struct Site {
    socket: tokio::net::UdpSocket,
    tunnel: Tunn,
    site: u8,
}

impl Site {
    async fn new(port: u16, site: u8, key: u8) -> Self {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(("127.0.0.1", port)).await.unwrap();
        Self {
            socket,
            site,
            tunnel: tunnel(key, site >= 3),
        }
    }

    fn grant(&self, key: u8) -> Value {
        let n = self.site;
        json!({
            "subject_id":"account","device_id":format!("router-{n}"),"peer_id":"site",
            "public_key":config::public(key), "pre_shared_key":config::key(43),
            "allowed_ips":[format!("10.10.{n}.2/32"), format!("192.168.{n}.0/24"),format!("fd{n}::/64")],
            "endpoint": self.socket.local_addr().unwrap().to_string(), "persistent_keepalive":25
        })
    }

    async fn send(&mut self, data: &[u8]) {
        let mut out = [0; 4096];
        let TunnResult::WriteToNetwork(frame) = self.tunnel.encapsulate(data, &mut out) else {
            panic!("expected an encrypted datagram")
        };
        self.socket.send(frame).await.unwrap();
    }

    fn decode<'a>(&mut self, data: &[u8], out: &'a mut [u8]) -> TunnResult<'a> {
        let addr = self.socket.peer_addr().unwrap();
        self.tunnel.decapsulate(Some(addr.ip()), data, out)
    }

    async fn receive(&mut self) -> Vec<u8> {
        let (mut input, mut out) = ([0; 4096], [0; 4096]);
        loop {
            let count = self.socket.recv(&mut input).await.unwrap();
            match self.decode(&input[..count], &mut out) {
                TunnResult::WriteToTunnelV6(ip, _) | TunnResult::WriteToTunnelV4(ip, _) => {
                    return ip.to_vec();
                }
                TunnResult::WriteToNetwork(frame) => {
                    self.socket.send(frame).await.unwrap();
                }
                TunnResult::Done => (),
                TunnResult::Err(err) => panic!("decapsulation failed: {err:?}"),
            }
            self.flush(&mut out).await;
        }
    }

    async fn flush(&mut self, out: &mut [u8]) {
        while let TunnResult::WriteToNetwork(frame) = self.tunnel.decapsulate(None, &[], out) {
            self.socket.send(frame).await.unwrap();
        }
    }

    async fn denied(&mut self) {
        self.send(&echo(self.site, self.site)).await;
        assert!(
            timeout(Duration::from_millis(200), self.receive())
                .await
                .is_err()
        );
    }

    async fn ping(&mut self) {
        self.ping_server(self.site).await;
    }

    async fn ping_server(&mut self, hub: u8) {
        let request = echo(self.site, hub);
        self.send(&request).await;
        let reply = timeout(Duration::from_secs(5), self.receive())
            .await
            .expect("echo timeout");
        assert_eq!(reply[40], 129);
        assert_eq!(&reply[24..40], &request[8..24]);
        assert_eq!(&reply[44..], &request[44..]);
    }
}

fn packet(site: u8, target: &str, protocol: u8) -> Vec<u8> {
    let source = format!("fd{site}::42").parse::<Ipv6Addr>().unwrap();
    let mut packet = vec![0x60, 0, 0, 0, 0, 8, protocol, 60];
    packet.extend(source.octets());
    packet.extend(target.parse::<Ipv6Addr>().unwrap().octets());
    packet.extend([128, 0, 0, 0, 1, 2, 3, 4]);
    packet
}

fn echo(site: u8, hub: u8) -> Vec<u8> {
    let mut request = packet(site, &format!("fd77:{hub}::1"), 58);
    let sum = checksum(&request[8..], 58 + 8);
    request[42..44].copy_from_slice(&sum.to_be_bytes());
    request
}

fn checksum(bytes: &[u8], extra: u32) -> u16 {
    let sum = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u32::from(u16::from_be_bytes(*pair)))
        .sum::<u32>()
        + extra;
    let folded = (sum & 65535) + (sum >> 16);
    !((folded & 65535) + (folded >> 16)) as u16
}

fn lan_packet(from: u8, to: u8, ttl: u8) -> Vec<u8> {
    let mut packet = vec![0x45, 0, 0, 24, 0, 1, 0, 0, ttl, 253, 0, 0];
    packet.extend([192, 168, from, 88, 192, 168, to, 77]);
    let sum = checksum(&packet, 0);
    packet[10..12].copy_from_slice(&sum.to_be_bytes());
    packet.extend([1, 2, 3, 4]);
    packet
}

async fn lan(from: &mut Site, to: &mut Site) {
    // An authenticated site cannot keep using its former LAN after replacement.
    if from.site == 6 {
        from.send(&lan_packet(5, to.site, 60)).await;
    }
    from.send(&lan_packet(from.site, to.site, 60)).await;
    let observed = timeout(Duration::from_secs(3), to.receive()).await.unwrap();
    assert_eq!(observed, lan_packet(from.site, to.site, 59));
}

async fn stats(path: &Path, id: &str) -> Value {
    let query = json!({"group_by":"detail","filter":{"server_id":id,"peer_id":"site"}});
    let page = post(path, "/v1/traffic", query, 200).await;
    assert_eq!(page["rows"].as_array().unwrap().len(), 1, "{page}");
    let row = &page["rows"][0];
    assert_eq!(row["subject_id"], "account");
    assert_eq!(row["byte_basis"], "inner_ip");
    assert!(row["active_connections"].is_null());
    row.clone()
}

async fn server_id(path: &Path, port: u16) -> String {
    let list = get(path, ROOT).await;
    let tag = format!("hub-{port}");
    let server = list["servers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["tag"] == tag)
        .unwrap();
    assert_eq!(server["traffic"], "raw_ip");
    server["server_id"].as_str().unwrap().to_owned()
}

async fn install(path: &Path, port: u16, n: u8) -> Site {
    let uri = format!("{ROOT}/{}", server_id(path, port).await);
    let state = get(path, &uri).await;
    assert_eq!(state["traffic"], "raw_ip");
    assert_eq!(state["peers"], json!([]));
    let mut site = Site::new(port, n, 42).await;
    let grant = site.grant(42);
    let next = post(path, &uri, change(&state, json!([grant]), json!([])), 200).await;
    assert_eq!(next["peers"][0]["persistent_keepalive"], 25);
    assert_eq!(next["peers"][0]["allowed_ips"], grant["allowed_ips"]);
    site.ping().await;
    let row = stats(path, state["server_id"].as_str().unwrap()).await;
    assert_eq!(row["device_id"], format!("router-{n}"));
    assert_eq!(row["uplink_bytes"], "48");
    assert_eq!(row["downlink_bytes"], "48");
    site
}

async fn rotate(path: &Path, port: u16, old: &mut Site) -> Site {
    let id = server_id(path, port).await;
    let uri = format!("{ROOT}/{id}");
    let state = get(path, &uri).await;
    let before = stats(path, &id).await;
    let mut next = Site::new(port, old.site, 47).await;
    let batch = change(&state, json!([next.grant(47)]), json!([config::public(42)]));
    post(path, &uri, batch.clone(), 200).await;
    post(path, &uri, batch, 409).await;
    next.ping().await;
    let after = stats(path, &id).await;
    assert_eq!(before["id"], after["id"]);
    assert_eq!(
        traffic::bytes(&after, "uplink_bytes"),
        traffic::bytes(&before, "uplink_bytes") + 48
    );
    old.denied().await;
    next
}

async fn transit(from: &mut Site, to: &mut Site) {
    let mut data = packet(from.site, &format!("fd{}::42", to.site), 253);
    from.send(&data).await;
    data[7] -= 1;
    assert_eq!(
        timeout(Duration::from_secs(3), to.receive()).await.unwrap(),
        data
    );
}

async fn revoke(path: &Path, port: u16, peer: &mut Site) {
    let id = server_id(path, port).await;
    let uri = format!("{ROOT}/{id}");
    let state = get(path, &uri).await;
    let batch = change(&state, json!([]), json!([config::public(47)]));
    let empty = post(path, &uri, batch, 200).await;
    assert_eq!(empty["peers"], json!([]));
    let final_row = stats(path, &id).await;
    peer.denied().await;
    let again = stats(path, &id).await;
    for field in ["uplink_bytes", "downlink_bytes", "id"] {
        assert_eq!(final_row[field], again[field]);
    }
}

async fn verify_capabilities(path: &Path) {
    let listing = discover(path).await;
    assert_eq!(listing["servers"].as_array().unwrap().len(), 4);
    let caps = get(path, "/v1/runtime/capabilities").await;
    assert_eq!(caps["wireguard_peers_raw_ip"], 1);
}

async fn install_sites(path: &Path, ports: [u16; 4]) -> [Site; 4] {
    verify_capabilities(path).await;
    [
        install(path, ports[0], 1).await,
        install(path, ports[1], 2).await,
        install(path, ports[2], 3).await,
        install(path, ports[3], 4).await,
    ]
}

async fn scenario(path: &Path, ports: [u16; 4]) {
    let [mut a, mut b, mut c, mut d] = install_sites(path, ports).await;
    guards::accounting(path, ports, &mut a, &mut c).await;
    guards::validate(path, ports).await;
    conflict(path, ports[1], &a).await;
    neighbor(path, ports[3], &mut d).await;
    guards::continuous(path, ports, &mut d).await;
    for (port, old) in [(ports[0], &mut a), (ports[2], &mut c)] {
        let mut rotated = rotate(path, port, old).await;
        transit(&mut b, &mut rotated).await;
        guards::queued(path, ports, &mut rotated, &mut b).await;
        transit(&mut d, &mut b).await;
    }
    guards::reload(path, ports[1]).await;
}

async fn neighbor(path: &Path, port: u16, survivor: &mut Site) {
    let uri = format!("{ROOT}/{}", server_id(path, port).await);
    for subnet in [5, 6] {
        let state = get(path, &uri).await;
        let mut neighbor = Site::new(port, subnet, 59).await;
        let mut grant = neighbor.grant(59);
        grant["peer_id"] = json!("neighbor");
        grant["device_id"] = json!("router-4");
        post(path, &uri, change(&state, json!([grant]), json!([])), 200).await;
        neighbor.ping_server(survivor.site).await;
        transit(&mut neighbor, survivor).await;
        lan(&mut neighbor, survivor).await;
        transit(survivor, &mut neighbor).await;
    }
    let state = get(path, &uri).await;
    let batch = change(&state, json!([]), json!([config::public(59)]));
    post(path, &uri, batch, 200).await;
    survivor.ping().await;
}

async fn claim(path: &Path, port: u16) -> u16 {
    let uri = format!("{ROOT}/{}", server_id(path, port).await);
    let state = get(path, &uri).await;
    let mut extra = peer(63, 63);
    extra["allowed_ips"] = json!(["172.20.0.0/16"]);
    let batch = change(&state, json!([extra]), json!([]));
    request(path, &uri, Some(batch)).await.0
}

async fn simultaneous(path: &Path, ports: [u16; 4]) {
    let (a, b) = tokio::join!(claim(path, ports[1]), claim(path, ports[3]));
    assert!(matches!((a, b), (200, 409) | (409, 200)), "{a} {b}");
}

async fn conflict(path: &Path, port: u16, other: &Site) {
    let uri = format!("{ROOT}/{}", server_id(path, port).await);
    let state = get(path, &uri).await;
    let batch = change(&state, json!([other.grant(42)]), json!([]));
    post(path, &uri, batch, 409).await;
    assert_eq!(get(path, &uri).await, state);
}

fn raw_server(port: u16, n: u8) -> Value {
    let mut hub = server(port, n >= 3);
    hub["name"] = json!(format!("hub-{port}"));
    hub["protocol"]["traffic"] = json!("raw_ip");
    hub["protocol"]["mtu"] = json!(1408);
    hub["protocol"]["addresses"] = json!([format!("10.10.{n}.1/32"), format!("fd77:{n}::1/128")]);
    hub["rules"] = json!([{"masks":["0.0.0.0/0","::/0"],"action":"allow"}]);
    hub
}

#[tokio::test]
async fn raw_ip_four_servers_exchange_sites_rotate_and_revoke() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = control_path(directory.path());
    let sockets: [_; 4] = std::array::from_fn(|_| UdpSocket::bind("127.0.0.1:0").unwrap());
    let ports = sockets.each_ref().map(|s| s.local_addr().unwrap().port());
    let mut config = vec![json!({"clash_api_path":path,"secret":SECRET,"management_api":true})];
    for (index, port) in ports.into_iter().enumerate() {
        config.push(raw_server(port, index as u8 + 1));
    }
    drop(sockets);
    let _server = support::start(&json!(config))?;
    timeout(Duration::from_secs(45), scenario(&path, ports)).await?;
    Ok(())
}
