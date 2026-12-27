use super::*;

use crate::atomic::AtomicU64;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
struct Peer {
    address: String,
    delay: Arc<AtomicU64>,
    fail: Arc<AtomicBool>,
    _task: tokio_util::task::AbortOnDropHandle<()>,
}
async fn peer() -> Peer {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let address = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let delay = Arc::new(AtomicU64::new(1));
    let fail = Arc::new(AtomicBool::new(false));
    let peer_delay = delay.clone();
    let peer_fail = fail.clone();
    let task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(async move {
        serve(listener, peer_fail, peer_delay).await;
    }));
    Peer {
        address,
        delay,
        fail,
        _task: task,
    }
}

async fn serve(
    listener: tokio::net::TcpListener,
    peer_fail: Arc<AtomicBool>,
    peer_delay: Arc<AtomicU64>,
) {
    loop {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(stream.read_u8().await.unwrap());
        }
        assert!(header.starts_with(b"CONNECT probe.invalid:80 HTTP/1.1\r\n"));
        if peer_fail.load(Relaxed) {
            continue;
        }
        reply(stream, &peer_delay).await;
    }
}
async fn reply(mut stream: tokio::net::TcpStream, peer_delay: &AtomicU64) {
    stream
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await
        .unwrap();
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(stream.read_u8().await.unwrap());
    }
    assert!(header.starts_with(b"HEAD /"));
    tokio::time::sleep(Duration::from_millis(peer_delay.load(Relaxed))).await;
    stream
        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
}
fn source(a: &str, b: &str) -> Catalog {
    let configs = serde_json::from_value(json!([
            {
                "client_group": "auto",
                "type": "url-test",
                "url": "http://probe.invalid/",
                "tolerance": 100,
                "client_chains": [
                    {"chain": [{"name": "a", "address": a, "protocol": {"type": "http"}}]},
                    {"chain": [{"name": "b", "address": b, "protocol": {"type": "http"}}]}
                ]
            },
            {"client_group":"manual","type":"selector","client_chains":["auto"]},
            {"client_group":"parent","type":"url-test","url":"http://probe.invalid/","client_chains":["manual"]},
            {"client_group":"path","client_chains":[{"name":"via-manual","chain":["manual"]}]}
        ]))
        .unwrap();
    let validated = crate::config::create_server_configs(configs).unwrap();
    validated.catalog.unwrap()
}
struct Session<'a> {
    runtime: &'a ControlRuntime,
    generation: &'a Generation,
    members: Vec<String>,
    query: ProbeQuery,
}
impl Session<'_> {
    async fn choose(&self, expected: &str) {
        let generation = self.generation;
        probe_group(self.runtime, generation, &self.members, &self.query)
            .await
            .unwrap();
        let eligible = self.members.iter().map(String::as_str).collect();
        let selected = generation.catalog.selection.automatic.0["auto"]
            .choose(&eligible, false)
            .unwrap();
        let displayed =
            crate::clash_api::dto::proxies(generation)["proxies"]["auto"]["now"].clone();
        assert_eq!(displayed, selected);
        assert_eq!(selected, expected);
    }
    async fn switch(&mut self, a: &Peer, b: &Peer) {
        a.delay.store(250, Relaxed);
        self.choose("b").await;
        a.delay.store(1, Relaxed);
        b.delay.store(30, Relaxed);
        self.choose("b").await;
        b.fail.store(true, Relaxed);
        self.choose("a").await;
        b.fail.store(false, Relaxed);
        b.delay.store(1, Relaxed);
        a.delay.store(250, Relaxed);
        self.choose("b").await;
        self.query.url.set_path("/different");
        a.delay.store(1, Relaxed);
        b.delay.store(250, Relaxed);
        self.choose("b").await;
    }
    async fn routed(&self) {
        let generation = self.generation;
        let group = &generation.catalog.selection.automatic.0["auto"];
        let initial = tokio::time::Instant::now();
        assert!(group.due_members(initial).is_some());
        probe(self.runtime, generation, "auto", &self.query)
            .await
            .unwrap();
        let next = initial + Duration::from_secs(300);
        assert!(group.due_members(next).is_none());
        request(generation, "auto", &self.query).await.unwrap();
        self.indirect().await;
        assert!(group.due_members(next).is_some());
    }
    async fn indirect(&self) {
        for name in ["manual", "parent", "via-manual"] {
            probe(self.runtime, self.generation, name, &self.query)
                .await
                .unwrap();
        }
    }
    async fn recover(&self) {
        let automatic = &self.generation.catalog.selection.automatic;
        let group = &automatic.0["auto"];
        automatic.record("a", &group.config.url, Some(1));
        automatic.record("b", &group.config.url, None);
        self.indirect().await;
        assert!(
            self.runtime
                .select(1, "auto".into(), "a".into())
                .await
                .is_err()
        );
    }
}
fn check_dto(generation: &Generation) {
    let dto = &crate::clash_api::dto::proxies(generation)["proxies"]["auto"];
    assert_eq!(dto["type"], "URLTest");
    assert_eq!(dto["health"], "healthy");
    assert_eq!(dto["alive"], true);
    assert_eq!(dto["udpNow"], Value::Null);
}
pub(super) async fn check() {
    tokio::time::timeout(Duration::from_secs(10), scenario())
        .await
        .unwrap();
}
async fn scenario() {
    let a = peer().await;
    let b = peer().await;
    let catalog = source(&a.address, &b.address);
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let generation = Arc::new(generation(catalog, Arc::new(Answers(Vec::new()))));
    publish_for_api_probes(&service.runtime, &generation).await;
    let mut session = session(&service.runtime, &generation);
    session.switch(&a, &b).await;
    check_dto(&generation);
    a.fail.store(true, Relaxed);
    session.routed().await;
    a.fail.store(false, Relaxed);
    b.fail.store(true, Relaxed);
    session.recover().await;
    service.shutdown().await;
}

fn session<'a>(runtime: &'a ControlRuntime, generation: &'a Generation) -> Session<'a> {
    let members = vec!["a".into(), "b".into()];
    let query = query();
    Session {
        runtime,
        generation,
        members,
        query,
    }
}
