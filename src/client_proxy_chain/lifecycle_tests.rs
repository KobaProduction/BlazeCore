use super::*;
use crate::async_stream::AsyncStream;
use crate::control::runtime::{ControlRuntime, ControlService, Generation};
use crate::control::selection::SelectionView;
use crate::resources::ResourceScope;
use blazecore_test_support::measure::{process_usage, settle};
use serde_json::json;
use std::io;
use std::net::SocketAddr;
use std::sync::Weak;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_util::task::AbortOnDropHandle;

const CLEANUP: Duration = Duration::from_secs(5);

async fn peer(marker: Option<u8>) -> (SocketAddr, AbortOnDropHandle<()>) {
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let address = ([127, 0, 0, 1], listener.local_addr().unwrap().port()).into();
    let task = tokio::spawn(serve(listener, marker));
    (address, AbortOnDropHandle::new(task))
}
async fn serve(listener: TcpListener, marker: Option<u8>) {
    let mut sessions = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (socket, _) = accepted.unwrap();
                socket.set_nodelay(true).unwrap();
                sessions.spawn(session(socket, marker));
            }
            result = sessions.join_next(), if !sessions.is_empty() => {
                check_disconnect(result.unwrap().unwrap());
            }
        }
    }
}
fn check_disconnect(result: io::Result<()>) {
    if let Err(error) = result {
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
            ),
            "{error}"
        );
    }
}
async fn accept_greeting(socket: &mut TcpStream) -> io::Result<()> {
    let mut greeting = [0; 3];
    socket.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 1, 0]);
    socket.write_all(&[5, 0]).await
}

async fn session(mut socket: TcpStream, marker: Option<u8>) -> io::Result<()> {
    accept_greeting(&mut socket).await?;
    let mut header = [0; 3];
    socket.read_exact(&mut header).await?;
    assert_eq!(header, [5, 1, 0]);
    let target = crate::socks_handler::read_location_direct(&mut socket).await?;
    socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    if let Some(marker) = marker {
        return respond(socket, marker).await;
    }
    let address = target
        .to_socket_addr_nonblocking()
        .expect("literal fixture target");
    assert!(address.ip().is_loopback());
    let mut onward = TcpStream::connect(address).await?;
    onward.set_nodelay(true)?;
    tokio::io::copy_bidirectional(&mut socket, &mut onward).await?;
    Ok(())
}
async fn respond(mut socket: TcpStream, marker: u8) -> io::Result<()> {
    let mut bytes = [0; 4];
    while socket.read_exact(&mut bytes).await.is_ok() {
        if bytes == *b"HEAD" {
            let mut head = bytes.to_vec();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(socket.read_u8().await?);
            }
            socket
                .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                .await?;
            break;
        }
        assert_eq!(bytes, *b"ping");
        socket.write_all(&[marker, b'i', b'n', b'g']).await?;
    }
    Ok(())
}
fn config(east: SocketAddr, west: SocketAddr, relay: SocketAddr) -> serde_json::Value {
    let proxy = |name: &str, address: SocketAddr| json!({"name":name,"address":address.to_string(),"protocol":{"type":"socks"}});
    json!([
        {"client_group":"east","client_chain":proxy("east-leaf",east)},
        {"client_group":"west","client_chain":proxy("west-leaf",west)},
        {"client_group":"relay","client_chain":proxy("relay-leaf",relay)},
        {"client_group":"manual","type":"selector","client_chains":[{"chain":["east"]},{"name":"via-west","chain":["relay","west"]}]},
        {"client_group":"auto","type":"url-test","url":"http://192.0.2.1/","interval":1,"timeout":1000,"lazy":false,
         "client_chains":[{"chain":["manual"]},{"chain":["east"]}]},
        {"address":"0.0.0.0:0","protocol":{"type":"socks"},"rules":[{"mask":"0.0.0.0/0","action":"allow","client_chain":"manual"}]}
    ])
}
fn build(
    id: u64,
    east: SocketAddr,
    west: SocketAddr,
    relay: SocketAddr,
    resources: &Arc<ResourceScope>,
) -> (Arc<Generation>, ClientProxyChain) {
    let configs = serde_json::from_value(config(east, west, relay)).unwrap();
    let mut validated = crate::config::create_server_configs(configs).unwrap();
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let chain = chain(&validated.configs[0], &resolver, resources);
    (
        Arc::new(Generation {
            id,
            managed_inbounds: None,
            #[cfg(all(
                any(unix, windows),
                any(feature = "flow-stack", not(target_os = "linux")),
                any(feature = "wireguard", feature = "amneziawg")
            ))]
            wireguard_servers: Default::default(),
            catalog: validated.catalog.take().unwrap(),
            rules: Vec::new(),
            probes: crate::control::probes::ProbeState::new(resolver, Vec::new(), resources),
            leaf_udp_support: Default::default(),
        }),
        chain,
    )
}
fn chain(
    config: &crate::config::ResolvedConfig,
    resolver: &Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> ClientProxyChain {
    let crate::config::ResolvedConfig::Server(server) = config else {
        panic!()
    };
    let crate::config::ResolvedRuleActionConfig::Allow { client_chains, .. } =
        &server.rules.iter().next().unwrap().action
    else {
        panic!()
    };
    crate::tcp::chain_builder::try_build_client_proxy_chain(
        client_chains.iter().next().unwrap().hops.clone(),
        resolver.clone(),
        resources,
    )
    .unwrap()
}
async fn echo(stream: &mut dyn crate::async_stream::AsyncStream, marker: u8) {
    timeout(CLEANUP, async {
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut bytes = [0; 4];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(bytes, [marker, b'i', b'n', b'g']);
    })
    .await
    .unwrap();
}

fn sample(resources: &ResourceScope) -> (usize, usize, usize, usize) {
    let resources = resources.snapshot();
    (
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks(),
        process_usage(std::process::id()).unwrap().fds,
        resources.connections.active,
        resources.streams.active,
    )
}

#[test]
fn path_lifecycle_churn_releases_generations_tasks_and_sockets() {
    if std::env::var_os("BLAZECORE_PATH_CHILD").is_none() {
        return isolated();
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            timeout(Duration::from_secs(360), exercise()).await.unwrap();
        });
}
fn isolated() {
    const NAME: &str = "client_proxy_chain::lifecycle_tests::path_lifecycle_churn_releases_generations_tasks_and_sockets";
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--nocapture"])
        .env("BLAZECORE_PATH_CHILD", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    print!("{stdout}");
    eprint!("{}", String::from_utf8_lossy(&output.stderr));
    assert!(output.status.success());
    assert!(stdout.contains("test result: ok. 1 passed;"));
}
struct PathFixtures {
    east: SocketAddr,
    west: SocketAddr,
    relay: SocketAddr,
    resolver: Arc<dyn Resolver>,
    target: ResolvedLocation,
    downstream: Arc<dyn ProxyConnector>,
}

type RetainedStream = (Box<dyn AsyncStream>, u8);
type PinnedCarrier = (Arc<dyn CarrierDialer>, u8);

#[derive(Default)]
struct RetainedPaths {
    old: Vec<RetainedStream>,
    pinned: Vec<PinnedCarrier>,
}

impl RetainedPaths {
    async fn verify_pinned(&self) {
        for (prefix, marker) in &self.pinned {
            let mut stream = prefix.open_stream().await.unwrap();
            echo(stream.as_mut(), *marker).await;
        }
    }
}

async fn exercise() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let (east, _east) = peer(Some(b'E')).await;
    let (west, _west) = peer(Some(b'W')).await;
    let (relay, _relay) = peer(None).await;
    let fixtures = fixtures(east, west, relay, &resources);
    let baseline = sample(&resources);
    for cycle in 0..12 {
        exercise_cycle(&fixtures, &resources, baseline, cycle).await;
    }
}
fn downstream(
    resolver: &Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> Arc<dyn ProxyConnector> {
    crate::tcp::proxy_connector_impl::create_proxy_connector(
        crate::config::test_support::from_json(json!({
            "address": "192.0.2.100:80", "protocol": {"type": "socks"}
        }))
        .unwrap(),
        resolver.clone(),
        resources,
    )
    .unwrap()
    .unwrap()
    .into()
}
#[derive(Default)]
struct Retired {
    generations: Vec<Weak<Generation>>,
    selections: Vec<Weak<SelectionView>>,
}
impl Retired {
    fn check(&self) {
        let generations = &self.generations;
        let selections = &self.selections;
        assert!(
            generations
                .iter()
                .all(|generation| generation.upgrade().is_none())
        );
        assert!(
            selections
                .iter()
                .all(|selection| selection.upgrade().is_none())
        );
    }
    fn record(&mut self, generation: &Arc<Generation>) {
        self.check();
        self.generations.push(Arc::downgrade(generation));
        self.selections
            .push(Arc::downgrade(&generation.catalog.selection));
    }
}

async fn exercise_cycle(
    fixtures: &PathFixtures,
    resources: &Arc<ResourceScope>,
    baseline: (usize, usize, usize, usize),
    cycle: usize,
) {
    let mut service = ControlService::new(Default::default()).unwrap();
    let mut paths = RetainedPaths::default();
    let mut retired = Retired::default();
    for id in 1..=4 {
        let (generation, chain) = activate(&service.runtime, fixtures, resources, id).await;
        retired.record(&generation);
        exercise_generation(&service.runtime, &generation, chain, fixtures, &mut paths).await;
    }
    drop(paths);
    service.shutdown().await;
    drop(service);
    retired.check();
    check_baseline(resources, baseline, cycle).await;
}
async fn activate(
    runtime: &ControlRuntime,
    fixtures: &PathFixtures,
    resources: &Arc<ResourceScope>,
    id: u64,
) -> (Arc<Generation>, ClientProxyChain) {
    let (generation, chain) = build(id, fixtures.east, fixtures.west, fixtures.relay, resources);
    runtime.begin_activation(&generation).await.unwrap();
    runtime.publish(generation.clone()).await.unwrap();
    runtime.resume().await.unwrap();
    (generation, chain)
}
async fn check_baseline(
    resources: &Arc<ResourceScope>,
    baseline: (usize, usize, usize, usize),
    cycle: usize,
) {
    let restored = settle(
        "path churn cleanup",
        CLEANUP,
        || sample(resources),
        |value| *value == baseline,
    )
    .await;
    let rss = process_usage(std::process::id()).unwrap().rss_kib;
    println!(
        "PATH_LIFECYCLE,cycle={cycle},tasks_fds_connections_streams={restored:?},rss_kib={rss}"
    );
}
async fn exercise_generation(
    runtime: &ControlRuntime,
    generation: &Generation,
    chain: ClientProxyChain,
    fixtures: &PathFixtures,
    paths: &mut RetainedPaths,
) {
    for turn in 0..16 {
        let marker = choose(runtime, generation, turn).await;
        let stream = fixtures.connect(&chain, marker).await;
        if turn < 2 {
            paths.retain(stream, marker, &chain, fixtures);
        }
        if turn == 2 {
            paths.verify_pinned().await;
        }
    }
    verify_retained(generation, paths).await;
    let weak = Arc::downgrade(chain.composition().unwrap());
    drop(chain);
    assert!(weak.upgrade().is_none());
    paths.verify_pinned().await;
}
async fn choose(runtime: &ControlRuntime, generation: &Generation, turn: usize) -> u8 {
    let (member, marker) = if turn.is_multiple_of(2) {
        ("east", b'E')
    } else {
        ("via-west", b'W')
    };
    runtime
        .select(generation.id, "manual".into(), member.into())
        .await
        .unwrap();
    marker
}
impl PathFixtures {
    async fn connect(&self, chain: &ClientProxyChain, marker: u8) -> Box<dyn AsyncStream> {
        let mut stream = chain
            .connect_tcp(self.target.clone(), &self.resolver)
            .await
            .unwrap()
            .client_stream;
        echo(stream.as_mut(), marker).await;
        stream
    }
}
impl RetainedPaths {
    fn retain(
        &mut self,
        stream: Box<dyn AsyncStream>,
        marker: u8,
        chain: &ClientProxyChain,
        fixtures: &PathFixtures,
    ) {
        self.old.push((stream, marker));
        let mut route = chain
            .select(false)
            .unwrap()
            .selected_route(&fixtures.resolver);
        // The excluded downstream hop leaves the entire selected path in the prefix.
        route.subsequent.push(fixtures.downstream.clone());
        self.pinned
            .push((route.prefix(fixtures.target.clone()), marker));
    }
}
async fn verify_retained(generation: &Generation, paths: &mut RetainedPaths) {
    // Publication retires control ownership; established transports still work.
    for (stream, marker) in &mut paths.old {
        echo(stream.as_mut(), *marker).await;
    }
    settle(
        "automatic recovery after selector burst",
        CLEANUP,
        || generation.catalog.selection.automatic.0["auto"].health("manual"),
        |health| *health == "healthy",
    )
    .await;
}

fn fixtures(
    east: SocketAddr,
    west: SocketAddr,
    relay: SocketAddr,
    resources: &Arc<ResourceScope>,
) -> PathFixtures {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let target: ResolvedLocation = NetLocation::from_str("192.0.2.100:80", None)
        .unwrap()
        .into();
    let downstream = downstream(&resolver, resources);
    PathFixtures {
        east,
        west,
        relay,
        resolver,
        target,
        downstream,
    }
}
