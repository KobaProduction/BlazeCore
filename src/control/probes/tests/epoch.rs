use super::*;

use tokio::net::{TcpListener, TcpStream};

async fn accept_head(listener: &TcpListener) -> TcpStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    for expected in ["CONNECT 192.0.2.1:80 HTTP/1.1", "HEAD / HTTP/1.1"] {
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
    stream
}
fn proxy_catalog(fast: &TcpListener, held: &TcpListener) -> Catalog {
    crate::config::create_server_configs(
            serde_json::from_value(json!([{
                "client_group": "manual",
                "type": "selector",
                "client_chains": [
                    {"chain": [{"name": "fast", "address": fast.local_addr().unwrap(), "protocol": {"type": "http"}}]},
                    {"chain": [{"name": "held", "address": held.local_addr().unwrap(), "protocol": {"type": "http"}}]},
                ],
            }]))
            .unwrap(),
        )
        .unwrap()
        .catalog
        .unwrap()
}
pub(super) async fn partial() {
    tokio::time::timeout(Duration::from_secs(5), scenario())
        .await
        .unwrap();
}
async fn scenario() {
    let fast = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let held = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let catalog = proxy_catalog(&fast, &held);
    let generation = Arc::new(generation(catalog, Arc::new(Answers(Vec::new()))));
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let runtime = &service.runtime;
    publish_for_api_probes(runtime, &generation).await;
    let members = ["fast".into(), "held".into()];
    let query = ProbeQuery {
        url: "http://192.0.2.1/".parse().unwrap(),
        timeout: Duration::from_secs(20),
        expected: Vec::new(),
    };
    let batch = probe_group(runtime, &generation, &members, &query);
    check(runtime, &generation, &query, batch, peers(&fast, &held)).await;
    service.shutdown().await;
}
async fn peers(fast: &TcpListener, held: &TcpListener) -> TcpStream {
    let (mut fast, held) = tokio::join!(accept_head(fast), accept_head(held));
    fast.write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    held
}
async fn check(
    runtime: &Arc<ControlRuntime>,
    generation: &Arc<Generation>,
    query: &ProbeQuery,
    batch: impl std::future::Future<Output = io::Result<Successes>>,
    peers: impl std::future::Future<Output = TcpStream>,
) {
    let mut group = Box::pin(batch);
    let mut held = tokio::select! {
        _held = peers => _held,
        _result = &mut group => panic!("the second probe must still be pending: {_result:?}"),
    };
    let history = |member| generation.probes.url_history(member, query.url.as_str());
    while history("fast").as_array().unwrap().is_empty() {
        assert!(futures::poll!(&mut group).is_pending());
        tokio::task::yield_now().await;
    }
    let fast_history = history("fast");
    finish(runtime, generation, group, &mut held, &fast_history).await;
    assert_eq!(history("fast"), fast_history);
    assert!(history("held").as_array().unwrap().is_empty());
}
async fn finish(
    runtime: &Arc<ControlRuntime>,
    generation: &Arc<Generation>,
    group: impl std::future::Future<Output = io::Result<Successes>>,
    held: &mut TcpStream,
    fast_history: &Value,
) {
    assert_eq!(fast_history.as_array().unwrap().len(), 1);
    assert!(fast_history[0]["delay"].as_u64().unwrap() > 0);

    runtime.begin_activation(generation).await.unwrap();
    runtime.resume().await.unwrap();
    assert_eq!(group.await.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    assert_eq!(
        held.read(&mut [0]).await.unwrap(),
        0,
        "cancellation closed the held peer"
    );
}
pub(super) async fn restart() {
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let generation = automatic_generation(1, 16, Arc::new(PendingAnswers::default()));
    publish_for_api_probes(&service.runtime, &generation).await;
    let group = &generation.catalog.selection.automatic.0["auto"];
    let round = automatic_round_fixture(group);
    let occupied = service.runtime.probes.acquire_many(16).await.unwrap();
    let epoch = service.runtime.probe_epoch();
    let task = run_automatic_round(round, &service.runtime, &generation, &epoch);
    let mut round = Box::pin(task);
    assert!(futures::poll!(&mut round).is_pending());
    service.runtime.begin_activation(&generation).await.unwrap();
    round.await;
    assert!(generation.probes.history.lock().is_empty());
    assert!(group.due_members(tokio::time::Instant::now()).is_some());
    drop(occupied);
    service.shutdown().await;
}
