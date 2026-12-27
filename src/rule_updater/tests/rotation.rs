use super::*;
use tokio::sync::oneshot::{Receiver, Sender};
#[derive(Clone, Copy)]
struct Case {
    outcome: &'static str,
    replace_generation: bool,
    whole_paths: bool,
}
struct Fixture {
    a: TcpListener,
    b: TcpListener,
    target: std::net::SocketAddr,
    case: Case,
    accepted: Option<Sender<()>>,
    stalled: Option<TcpStream>,
}

pub(super) async fn check() {
    let resources = new_scope(GlobalLimits::default());
    for outcome in ["success", "failure", "cancelled"] {
        for (replace_generation, whole_paths) in
            [(false, false), (false, true), (true, false), (true, true)]
        {
            Case {
                outcome,
                replace_generation,
                whole_paths,
            }
            .run(&resources)
            .await;
        }
    }
}
impl Case {
    fn attempts(self) -> usize {
        if self.whole_paths { 4 } else { 3 }
    }
    fn outcome_attempt(self) -> usize {
        usize::from(self.whole_paths)
    }
    async fn fixture(self, target: std::net::SocketAddr) -> (Fixture, Receiver<()>) {
        let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (accepted, admission) = tokio::sync::oneshot::channel();
        let fixture = Fixture {
            a,
            b,
            target,
            case: self,
            accepted: Some(accepted),
            stalled: None,
        };
        (fixture, admission)
    }
    async fn run(self, resources: &Arc<ResourceScope>) {
        let dir = directory();
        let path = dir.path().join("cache.json");
        write_rule(&path, OLD);
        let trap = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = trap.local_addr().unwrap();
        let (fixture, admission) = self.fixture(target).await;
        let config = fixture.config(&path);
        let task = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(fixture.serve()));
        self.exercise(config, resources, &path, admission).await;
        self.check_paths(task.await.unwrap(), &trap, &path).await;
    }
    async fn check_paths(self, selected: Vec<usize>, trap: &TcpListener, path: &Path) {
        self.assert_order(selected);
        assert!(
            timeout(Duration::from_millis(20), trap.accept())
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(path).unwrap(), VALID);
        assert!(!stage_path(path).exists());
    }
    fn assert_order(self, selected: Vec<usize>) {
        let Self {
            whole_paths,
            outcome,
            replace_generation,
        } = self;
        assert_eq!(
            selected,
            if whole_paths {
                vec![0, 0, 1, 1]
            } else {
                vec![0, 1, 0]
            },
            "outcome={outcome}, replace_generation={replace_generation}, whole_paths={whole_paths}"
        );
    }
    async fn exercise(
        self,
        config: Vec<Config>,
        resources: &Arc<ResourceScope>,
        path: &Path,
        mut admission: Receiver<()>,
    ) {
        let sources = crate::config::compile_configs(config.clone())
            .await
            .unwrap()
            .remote_rules;
        let mut refresh = initial(&config, &sources);
        for attempt in 0..self.attempts() {
            let cached = std::fs::read(path).unwrap();
            let dns = DnsRegistry::new(resources);
            let future = poll_once(&mut refresh, &config, &dns);
            self.check_attempt(attempt, future, &mut admission).await;
            if self.failed(attempt) {
                assert_eq!(std::fs::read(path).unwrap(), cached);
            }
            if self.replace_generation {
                refresh = rebuild(&config, &sources, &refresh);
            }
        }
    }
    fn failed(self, attempt: usize) -> bool {
        attempt == self.outcome_attempt() && self.outcome != "success"
    }
    async fn check_attempt(
        self,
        attempt: usize,
        future: impl Future<Output = io::Result<bool>>,
        admission: &mut Receiver<()>,
    ) {
        if !self.failed(attempt) {
            future.await.unwrap();
            return;
        }
        if self.outcome == "cancelled" {
            tokio::select! {
                _completed = future => panic!("download completed before cancellation: {_completed:?}"),
                _admitted = timeout(Duration::from_secs(5), admission) => _admitted.unwrap().unwrap(),
            }
        } else {
            assert!(
                future
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("configured rule download chain failed")
            );
        }
    }
}
fn initial(config: &[Config], sources: &[ResolvedRuleSource]) -> Refresh {
    Refresh::new(
        config.to_vec(),
        sources,
        cached_sources(sources),
        None,
        None,
    )
    .unwrap()
}
fn rebuild(config: &[Config], sources: &[ResolvedRuleSource], refresh: &Refresh) -> Refresh {
    Refresh::new(
        config.to_vec(),
        sources,
        refresh.memory.clone(),
        Some(refresh),
        None,
    )
    .unwrap()
}
async fn poll_once(
    refresh: &mut Refresh,
    config: &[Config],
    dns: &DnsRegistry,
) -> io::Result<bool> {
    let item = &mut refresh.scheduled[0];
    let context = RefreshContext {
        configs: config,
        transfer: Transfer::new(dns, GlobalLimits::default()),
        options: RefreshOptions::default(),
    };
    context
        .refresh_source(&item.source, &mut refresh.memory, &mut item.download)
        .await
}
impl Fixture {
    fn config(&self, path: &Path) -> Vec<Config> {
        let whole_paths = self.case.whole_paths;
        let a_client = serde_json::json!({"address": self.a.local_addr().unwrap().to_string(), "protocol": {"type": "socks"}});
        let b_client = serde_json::json!({"address": self.b.local_addr().unwrap().to_string(), "protocol": {"type": "socks"}});
        let mut source = source(&format!("http://{}/rules", self.target), path);
        source.download.as_mut().unwrap().client_chain = serde_json::from_value(if whole_paths {
            serde_json::json!("fetch")
        } else {
            serde_json::json!([{"pool": [a_client, b_client]}])
        })
        .unwrap();
        let mut config = configs(&source);
        if whole_paths {
            add_paths(&mut config, a_client, b_client);
        }
        config
    }
    async fn serve(mut self) -> Vec<usize> {
        let mut selected = Vec::new();
        for attempt in 0..self.case.attempts() {
            let (index, mut stream) = self.accept().await;
            selected.push(index);
            self.negotiate(&mut stream, attempt).await;
            self.respond(attempt, stream).await;
        }
        check_stalled(self.stalled).await;
        selected
    }
    async fn accept(&self) -> (usize, TcpStream) {
        timeout(Duration::from_secs(5), async {
            tokio::select! {
                _accepted = self.a.accept() => (0, _accepted.unwrap().0),
                _accepted = self.b.accept() => (1, _accepted.unwrap().0),
            }
        })
        .await
        .unwrap()
    }
    async fn negotiate(&self, stream: &mut TcpStream, attempt: usize) {
        if self.case.whole_paths && attempt % 2 == 1 {
            assert_eq!(
                socks_connect(stream).await,
                [5, 1, 0, 1, 192, 0, 2, 2, 4, 56]
            );
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
                .await
                .unwrap();
        }
        let port = self.target.port().to_be_bytes();
        assert_eq!(
            socks_connect(stream).await,
            [5, 1, 0, 1, 127, 0, 0, 1, port[0], port[1]]
        );
    }
    async fn respond(&mut self, attempt: usize, mut stream: TcpStream) {
        if attempt == self.case.outcome_attempt() {
            self.accepted.take().unwrap().send(()).unwrap();
            if self.case.outcome == "failure" {
                return;
            }
            if self.case.outcome == "cancelled" {
                self.stalled = Some(stream);
                return;
            }
        }
        stream
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
            .await
            .unwrap();
        let head = request(&mut stream).await;
        assert!(head.starts_with("GET /rules HTTP/1.1\r\n"));
        stream.write_all(&response(200, "", VALID)).await.unwrap();
    }
}
async fn check_stalled(stalled: Option<TcpStream>) {
    if let Some(mut stream) = stalled {
        assert_eq!(
            timeout(Duration::from_secs(5), stream.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0,
            "cancelled download retained its connection"
        );
    }
}
fn add_paths(config: &mut Vec<Config>, a_client: serde_json::Value, b_client: serde_json::Value) {
    config.insert(
        0,
        serde_json::from_value(serde_json::json!({
            "client_group":"inner", "client_chains":[[a_client], [b_client]]
        }))
        .unwrap(),
    );
    config.insert(
        0,
        serde_json::from_value(serde_json::json!({
            "client_group":"fetch", "client_chains":[
                {"name":"short", "chain":["inner"]},
                {"name":"long", "chain":["inner", {
                    "address":"192.0.2.2:1080", "protocol":{"type":"socks"}
                }]}
            ]
        }))
        .unwrap(),
    );
}
