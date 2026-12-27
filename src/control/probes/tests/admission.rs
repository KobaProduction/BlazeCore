use super::*;

use crate::control::selection::SelectionOwner;
use tokio::net::{TcpListener, TcpStream};
fn manual() -> Catalog {
    crate::config::create_server_configs(
        serde_json::from_value(json!([
            {"client_group":"manual","type":"selector","client_chains":[
                {"chain": [{"name":"a","address":"a.invalid:80","protocol":{"type":"http"}}]},
                {"chain": [{"name":"b","address":"b.invalid:80","protocol":{"type":"http"}}]}
            ]},
            {"client_group":"auto","type":"url-test","url":"http://probe.invalid/",
             "timeout":1000,"client_chains":["manual"]}
        ]))
        .unwrap(),
    )
    .unwrap()
    .catalog
    .unwrap()
}
pub(super) async fn waiting() {
    let catalog = manual();
    let resolver = Arc::new(ScheduledAnswers::default());
    let generation = Arc::new(generation(catalog, resolver.clone()));
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    publish_for_api_probes(&service.runtime, &generation).await;
    let mut owner = activate(&generation);

    let epoch = service.runtime.probe_epoch();
    wait(&service.runtime, &generation, &epoch, &resolver, &mut owner).await;
    invalidate(&service.runtime, &generation, &epoch, &mut owner).await;
    service.shutdown().await;
}

async fn invalidate(
    runtime: &ControlRuntime,
    generation: &Generation,
    epoch: &CancellationToken,
    owner: &mut SelectionOwner,
) {
    let group = &generation.catalog.selection.automatic.0["auto"];
    let mut round = Box::pin(run_automatic_round(
        automatic_round_fixture(group),
        runtime,
        generation,
        epoch,
    ));
    assert!(futures::poll!(&mut round).is_pending());
    owner.select("manual", "a").unwrap();
    owner.select("manual", "b").unwrap();
    round.await;
    assert_eq!(group.health("manual"), "unprobed");
    assert!(group.due_members(tokio::time::Instant::now()).is_some());
}
async fn wait(
    runtime: &ControlRuntime,
    generation: &Generation,
    epoch: &CancellationToken,
    resolver: &ScheduledAnswers,
    owner: &mut SelectionOwner,
) {
    let group = &generation.catalog.selection.automatic.0["auto"];
    let held = runtime.probes.acquire_many(16).await.unwrap();
    let fixture = automatic_round_fixture(group);
    let mut round = Box::pin(run_automatic_round(fixture, runtime, generation, epoch));
    assert_blocked(&mut round, resolver).await;
    owner.select("manual", "b").unwrap();
    drop(held);
    assert!(futures::poll!(&mut round).is_pending());
    assert_eq!(*resolver.calls.lock(), ["b.invalid"]);
    tokio::time::advance(Duration::from_millis(900)).await;
    assert!(futures::poll!(&mut round).is_pending());
    round.await;
    assert_eq!(group.health("manual"), "dead");
}

async fn assert_blocked(
    round: &mut (impl std::future::Future + Unpin),
    resolver: &ScheduledAnswers,
) {
    assert!(futures::poll!(&mut *round).is_pending());
    tokio::time::advance(Duration::from_secs(2)).await;
    assert!(futures::poll!(&mut *round).is_pending());
    assert!(resolver.calls.lock().is_empty());
}
fn queued_catalog(a: &TcpListener, b: &TcpListener) -> Catalog {
    let address = |listener: &tokio::net::TcpListener| {
        format!("127.0.0.1:{}", listener.local_addr().unwrap().port())
    };
    crate::config::create_server_configs(serde_json::from_value(json!([
            {"client_group":"manual", "type":"selector", "client_chains":[
                {"chain":[{"name":"a", "address":address(a), "protocol":{"type":"http"}}]},
                {"chain":[{"name":"b", "address":address(b), "protocol":{"type":"http"}}]}
            ]},
            {"client_group":"auto", "type":"url-test", "url":"http://probe.invalid/", "client_chain":"manual"}
        ])).unwrap()).unwrap().catalog.unwrap()
}
pub(super) async fn queued() {
    tokio::time::timeout(Duration::from_secs(10), scenario())
        .await
        .unwrap();
}

async fn assert_idle(a: &TcpListener) {
    assert!(
        tokio::time::timeout(Duration::from_millis(20), a.accept())
            .await
            .is_err()
    );
}
async fn scenario() {
    let a = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let b = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let catalog = queued_catalog(&a, &b);
    let generation = Arc::new(generation(
        catalog,
        Arc::new(crate::resolver::NativeResolver::new()),
    ));
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    publish_for_api_probes(&service.runtime, &generation).await;
    let mut owner = activate(&generation);
    let batch = Batch {
        runtime: &service.runtime,
        generation: &generation,
        listener: &b,
    };
    batch.check(&mut owner).await;
    assert_idle(&a).await;
    service.shutdown().await;
}

fn activate(generation: &Generation) -> SelectionOwner {
    let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
    owner
        .activate(generation.catalog.selection.clone())
        .unwrap();
    owner
}
struct Batch<'a> {
    runtime: &'a ControlRuntime,
    generation: &'a Generation,
    listener: &'a TcpListener,
}
impl Batch<'_> {
    async fn check(&self, owner: &mut SelectionOwner) {
        let generation = self.generation;
        let group = &generation.catalog.selection.automatic.0["auto"];
        let mut query = query();
        query.timeout = Duration::from_secs(4);
        for (attempt, invalidate) in [true, false].into_iter().enumerate() {
            self.attempt(owner, &query, invalidate).await;
            assert_eq!(
                group.health("manual"),
                if invalidate { "unprobed" } else { "healthy" }
            );
            let history = generation.probes.url_history("manual", query.url.as_str());
            assert_eq!(history.as_array().unwrap().len(), attempt + 1);
        }
    }
    async fn attempt(&self, owner: &mut SelectionOwner, query: &ProbeQuery, invalidate: bool) {
        let members = ["manual".to_string()];
        owner.select("manual", "a").unwrap();
        let held = self
            .runtime
            .probes
            .acquire_many(PROBE_CONCURRENCY as u32)
            .await
            .unwrap();
        let mut batch = Box::pin(probe_group(self.runtime, self.generation, &members, query));
        assert!(futures::poll!(&mut batch).is_pending());
        owner.select("manual", "b").unwrap();
        drop(held);
        let serve = self.serve(owner, invalidate);
        let (_, result) = tokio::join!(serve, batch);
        assert!(result.unwrap().contains_key("manual"));
    }
    async fn serve(&self, owner: &mut SelectionOwner, invalidate: bool) {
        let (mut stream, _) = self.listener.accept().await.unwrap();
        read(&mut stream).await;
        if invalidate {
            owner.select("manual", "a").unwrap();
            owner.select("manual", "b").unwrap();
        }
        stream
            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
    }
}
async fn read(stream: &mut TcpStream) {
    for expected in ["CONNECT probe.invalid:80 HTTP/1.1", "HEAD / HTTP/1.1"] {
        let mut header = Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            header.push(stream.read_u8().await.unwrap());
            assert!(header.len() < 8192);
        }
        assert!(header.starts_with(expected.as_bytes()));
        if expected.starts_with("CONNECT") {
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
        }
    }
}
