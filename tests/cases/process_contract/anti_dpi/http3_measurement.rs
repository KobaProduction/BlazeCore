use std::{
    net::{SocketAddr, TcpListener},
    time::{Duration, Instant},
};

use blazecore::anti_dpi_probe::{ProbeRequest, Sample, SocksTraffic, Transport, compare};
use serde_json::{Value, json};
use tokio::sync::Notify;

use super::super::diagnostics::{SECRET, connections_snapshot_after_close};
use super::process_usage::{ProcessUsage, sample};
use super::{PROTECTED, Process, Reply, origin, serve_probe};

const WARMUP_GETS: usize = 8;
const MEASURED_GETS: usize = 128;
const BODY: &[u8] = b"data";

#[tokio::test]
#[ignore = "manual Windows loopback HTTP/3 resource measurement"]
async fn anti_dpi_measure_http3_quic_repeat_on_windows() {
    let (origin, ca) = origin();
    for pair in 1..=4 {
        for profiled in [pair % 2 == 0, pair % 2 != 0] {
            let result = measure_block(&origin, ca.as_bytes(), profiled).await;
            println!(
                "{}",
                json!({
                    "pair": pair,
                    "mode": if profiled { "quic_initial_repeat" } else { "direct" },
                    "sample": result,
                })
            );
        }
    }
}

async fn measure_block(endpoint: &quinn::Endpoint, ca: &[u8], profiled: bool) -> Value {
    let mut run = Run::launch(endpoint, profiled).await;
    for _ in 0..WARMUP_GETS / 2 {
        probe_pair(endpoint, run.request(ca)).await;
    }
    let repeats_before = repeats(&connections_snapshot_after_close(run.controller).await);
    let (mut totals, usage) = run.sample_pairs(endpoint, ca).await;
    let repeats_after = repeats(&connections_snapshot_after_close(run.controller).await);
    let datagrams = repeats_after.0 - repeats_before.0;
    let payload_bytes = repeats_after.1 - repeats_before.1;
    assert_eq!(datagrams > 0, profiled);
    assert_eq!(payload_bytes > 0, profiled);
    let pid = run.process.child.id();
    run.process.stop(false);

    totals.elapsed_ms.sort_unstable();
    assert_eq!(totals.elapsed_ms.len(), MEASURED_GETS);
    report(pid, usage, totals, (datagrams, payload_bytes))
}

fn stand(
    baseline: SocketAddr,
    strategy: SocketAddr,
    controller: SocketAddr,
    origin: SocketAddr,
    profiled: bool,
) -> Value {
    let mut rule = json!({
        "conditions": {"all": [{"network": "udp"}, {"domain": [PROTECTED]}]},
        "client_chain": "direct",
        "override_address": origin,
    });
    if profiled {
        rule["anti_dpi"] = json!("repeat");
    }
    let listener = |address| {
        json!({
            "address": address, "protocol": {"type": "socks"}, "sniff": false,
            "rules": [rule, {"conditions": {"any_destination": true}, "action": "block"}],
        })
    };
    json!([
        {"global_settings": {"anti_dpi_profiles": {"repeat": {"strategy": "quic_initial_repeat"}}}},
        {"clash_api_address": controller, "secret": SECRET},
        listener(baseline),
        listener(strategy),
    ])
}

async fn probe_pair(endpoint: &quinn::Endpoint, request: ProbeRequest<'_>) -> [Sample; 2] {
    let [baseline_done, strategy_done] = [Notify::new(), Notify::new()];
    let probe = async {
        let report = compare(request).await;
        baseline_done.notify_one();
        strategy_done.notify_one();
        report.unwrap()
    };
    let (report, (), ()) = tokio::time::timeout(Duration::from_secs(12), async {
        tokio::join!(
            probe,
            serve_probe(endpoint, Reply::Get(Some(BODY)), &baseline_done),
            serve_probe(endpoint, Reply::Get(Some(BODY)), &strategy_done),
        )
    })
    .await
    .expect("a local HTTP/3 comparison did not finish");
    assert_eq!(report.transport, Transport::Http3);
    check_samples([report.baseline, report.strategy])
}

fn check_samples(samples: [Sample; 2]) -> [Sample; 2] {
    for probe in &samples {
        assert!(probe.reachable(), "{probe:?}");
        assert_eq!(probe.status, Some(200));
        assert_eq!(probe.body_bytes, Some(BODY.len()));
        assert!(probe.socks_traffic.tcp_sent_bytes > 0);
        assert!(probe.socks_traffic.tcp_received_bytes > 0);
        assert!(probe.socks_traffic.udp_sent_bytes > 0);
        assert!(probe.socks_traffic.udp_received_bytes > 0);
    }
    samples
}

fn repeats(snapshot: &Value) -> (u64, u64) {
    snapshot.get("blazecoreUdpRepeats").map_or((0, 0), |value| {
        (
            value["datagrams"].as_u64().unwrap(),
            value["payloadBytes"].as_u64().unwrap(),
        )
    })
}

#[derive(Default)]
struct Samples {
    peak: usize,
    count: usize,
    elapsed_ms: Vec<u64>,
    traffic: SocksTraffic,
}

impl Samples {
    fn observe(&mut self, usage: &ProcessUsage) {
        self.peak = self.peak.max(usage.working_set_bytes);
        self.count += 1;
    }
    fn add(&mut self, probe: Sample) {
        self.elapsed_ms.push(probe.elapsed_ms);
        self.traffic.tcp_sent_bytes += probe.socks_traffic.tcp_sent_bytes;
        self.traffic.tcp_received_bytes += probe.socks_traffic.tcp_received_bytes;
        self.traffic.udp_sent_bytes += probe.socks_traffic.udp_sent_bytes;
        self.traffic.udp_received_bytes += probe.socks_traffic.udp_received_bytes;
    }
}

struct Run {
    process: Process,
    _directory: tempfile::TempDir,
    baseline: SocketAddr,
    strategy: SocketAddr,
    controller: SocketAddr,
    target: String,
}

struct Usage {
    start_usage: ProcessUsage,
    end_usage: ProcessUsage,

    elapsed: Duration,
}

impl Run {
    async fn launch(endpoint: &quinn::Endpoint, profiled: bool) -> Self {
        let origin_addr = endpoint.local_addr().unwrap();
        let reservations = [(); 3].map(|()| TcpListener::bind("127.0.0.1:0").unwrap());
        let [baseline, strategy, controller] =
            reservations.each_ref().map(|tcp| tcp.local_addr().unwrap());
        let (process, directory) = Self::start_process(
            reservations,
            stand(baseline, strategy, controller, origin_addr, profiled),
        )
        .await;
        let target = Self::target_url(origin_addr);
        Self {
            process,
            _directory: directory,
            baseline,
            strategy,
            controller,
            target,
        }
    }

    fn target_url(origin_addr: SocketAddr) -> String {
        format!(
            "https://{PROTECTED}:{}/test?phase=http3",
            origin_addr.port()
        )
    }

    async fn start_process(
        reservations: [TcpListener; 3],
        settings: Value,
    ) -> (Process, tempfile::TempDir) {
        let directory = tempfile::tempdir().unwrap();
        let config_file = directory.path().join("stand.json");
        super::write_stand(&config_file, &settings);
        drop(reservations);
        let mut process = Process::start(&config_file, &["--no-reload"]);
        process.wait_for("Servers ready").await;
        (process, directory)
    }
    fn request<'a>(&'a self, ca: &'a [u8]) -> ProbeRequest<'a> {
        ProbeRequest {
            target: &self.target,
            baseline: self.baseline,
            strategy: self.strategy,
            transport: Transport::Http3,
            get_body: true,
            ca_pem: Some(ca),
        }
    }
    async fn sample_pairs(&self, endpoint: &quinn::Endpoint, ca: &[u8]) -> (Samples, Usage) {
        let start_usage = sample(&self.process.child).unwrap();
        let start = Instant::now();
        let mut totals = Samples::default();
        totals.observe(&start_usage);
        self.collect(endpoint, ca, &mut totals).await;
        let elapsed = start.elapsed();
        let end_usage = sample(&self.process.child).unwrap();
        totals.observe(&end_usage);
        (
            totals,
            Usage {
                start_usage,
                end_usage,
                elapsed,
            },
        )
    }
    async fn collect(&self, endpoint: &quinn::Endpoint, ca: &[u8], totals: &mut Samples) {
        for pair in 1..=MEASURED_GETS / 2 {
            for probe in probe_pair(endpoint, self.request(ca)).await {
                totals.add(probe);
            }
            if pair % 8 == 0 && pair < MEASURED_GETS / 2 {
                totals.observe(&sample(&self.process.child).unwrap());
            }
        }
    }
}
fn report(
    pid: u32,
    usage: Usage,
    totals: Samples,
    (datagrams, payload_bytes): (u64, u64),
) -> Value {
    json!({
        "pid": pid,
        "workers": 1,
        "warmup_gets": WARMUP_GETS,
        "successful_gets": MEASURED_GETS,
        "body_bytes_per_get": BODY.len(),
        "wall_ms": usage.elapsed.as_secs_f64() * 1000.0,
        "user_100ns_delta": usage.end_usage.user_100ns - usage.start_usage.user_100ns,
        "kernel_100ns_delta": usage.end_usage.kernel_100ns - usage.start_usage.kernel_100ns,
        "working_set_bytes_start": usage.start_usage.working_set_bytes,
        "working_set_bytes_end": usage.end_usage.working_set_bytes,
        "working_set_bytes_sampled_max": totals.peak,
        "working_set_sample_count": totals.count,
        "get_elapsed_ms_p50": totals.elapsed_ms[(MEASURED_GETS * 50).div_ceil(100) - 1],
        "get_elapsed_ms_p95": totals.elapsed_ms[(MEASURED_GETS * 95).div_ceil(100) - 1],
        "socks_traffic": totals.traffic,
        "repeat_datagrams": datagrams,
        "repeat_payload_bytes": payload_bytes,
    })
}
