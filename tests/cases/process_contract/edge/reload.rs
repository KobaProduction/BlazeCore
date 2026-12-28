use super::*;
use config::{Reservations, connector, identity, inbound};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::TokioExecutor;

#[tokio::test]
async fn retired_http_connections_cannot_reach_the_new_owner_of_a_reused_port() {
    timeout(Duration::from_secs(30), exercise_reload())
        .await
        .unwrap();
}

struct Fixture {
    edge: SocketAddr,
    backend: SocketAddr,
    identity: Value,
    h1: TlsConnector,
    h2: TlsConnector,
}

impl Fixture {
    fn new(reservations: &mut Reservations) -> Self {
        let (roots, identity) = identity();
        Self {
            edge: reservations.next(),
            backend: reservations.next(),
            identity,
            h1: connector(roots.clone(), b"http/1.1"),
            h2: connector(roots, b"h2"),
        }
    }

    fn document(&self, owner: &str, status: u16) -> Value {
        let mut target = self.identity.clone();
        target["protocol"] = json!({"type":"http_router","routes":[
            {"path":"/probe","action":{"type":"forward","inbound":owner,"send_proxy_protocol":"v2"}}
        ]});
        let mut entry = json!({"type":"tls","tls_targets":{"site.test":target}});
        if owner == "replacement" {
            entry["default_tls_target"] = self.fallback();
        }
        let leaf = json!({"type":"http_router","default":{"type":"error","status":status}});
        json!({"version":1,"settings":{"reload_grace_secs":60},"inbounds":{
            "edge":inbound(self.edge, entry, "block-all"),
            (owner):inbound(self.backend, leaf, "block-all")
        }})
    }

    fn fallback(&self) -> Value {
        let mut target = self.identity.clone();
        target["protocol"] = json!({"type":"http_router","routes":[
            {"path":"/site","action":{"type":"redirect","status":302,"location":"https://example.net/welcome"}}
        ],"default":{"type":"error","status":404}});
        target
    }
}

async fn exercise_reload() {
    let files = tempfile::tempdir().unwrap();
    let path = files.path().join("edge.json");
    let mut reservations = Reservations::default();
    let fixture = Fixture::new(&mut reservations);
    save(&path, &fixture.document("original", 409));
    drop(reservations);
    let mut core = Process::start(&path, &[]);
    core.wait_for("Servers ready").await;
    let mut old = Sessions::connect(&fixture).await;
    old.check(409).await;
    save(&path, &fixture.document("replacement", 418));
    core.wait_for("Servers ready").await;
    old.check(503).await;
    Sessions::connect(&fixture).await.check(418).await;
    http_responses(fixture.edge, &fixture.h1, "unmatched.test").await;
}

// Each pair owns exactly two TLS connections. Neither sender can reconnect on reload.
struct Sessions {
    h1: http1::SendRequest<Empty<Bytes>>,
    h2: http2::SendRequest<Empty<Bytes>>,
    _tasks: tokio::task::JoinSet<Result<(), hyper::Error>>,
}

impl Sessions {
    async fn connect(fixture: &Fixture) -> Self {
        let mut tasks = tokio::task::JoinSet::new();
        let http = tls_stream(fixture.edge, &fixture.h1, "site.test").await;
        let (h1, driver) = http1::handshake(TokioIo::new(http)).await.unwrap();
        tasks.spawn(driver);
        let http = tls_stream(fixture.edge, &fixture.h2, "site.test").await;
        let (h2, driver) = http2::handshake(TokioExecutor::new(), TokioIo::new(http))
            .await
            .unwrap();
        tasks.spawn(driver);
        Self {
            h1,
            h2,
            _tasks: tasks,
        }
    }

    async fn check(&mut self, status: u16) {
        let request = Request::get("/probe")
            .header("host", "site.test")
            .body(Empty::new())
            .unwrap();
        self.h1.ready().await.unwrap();
        let response = self.h1.send_request(request).await.unwrap();
        assert_eq!(response.status(), status, "HTTP/1.1");
        response.collect().await.unwrap();
        let request = Request::get("https://site.test/probe")
            .version(hyper::Version::HTTP_2)
            .body(Empty::new())
            .unwrap();
        self.h2.ready().await.unwrap();
        let response = self.h2.send_request(request).await.unwrap();
        assert_eq!(response.status(), status, "HTTP/2");
        response.collect().await.unwrap();
    }
}
