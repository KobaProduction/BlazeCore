use super::*;
use aws_lc_rs::digest::{Context, SHA256};
use blazecore_test_support::{
    socks5::{SocksDestination, decode_udp_datagram, encode_udp_datagram},
    test_fixture::find_blazecore_binary,
    test_servers::{start_tcp_stream_echo_server, start_udp_echo_server_with_suffix},
};
use rand::{Rng, SeedableRng, rngs::StdRng};
use serde_json::Value;
use std::{
    io::{Read, Write},
    net::SocketAddr,
    path::Path,
    time::Instant,
};

const ORDERS: [[bool; 2]; 2] = [[false, true], [true, false]];
const WARMUP: usize = 4;
const SAMPLES: usize = 128;
const SEED: u64 = 0x0057_4741_5747;
const TCP_BYTES: usize = 16 * 1024;
const UDP_BYTES: usize = 512;
const UDP_DEADLINE: Duration = Duration::from_millis(250);

#[tokio::test]
#[ignore = "opt-in WireGuard/AWG loopback measurement; use the same release harness and log settings for comparisons"]
async fn portable_loopback_measurement() -> io::Result<()> {
    if !cfg!(all(feature = "wireguard", feature = "amneziawg")) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "paired loopback measurement requires the wireguard and amneziawg Cargo features",
        ));
    }
    report_metadata()?;
    let tcp = seeded_payloads(TCP_BYTES);
    let udp = seeded_payloads(UDP_BYTES);
    for (pair, profiles) in ORDERS.into_iter().enumerate() {
        let repetition = pair + 1;
        for (position, amnezia) in profiles.into_iter().enumerate() {
            run_trial(repetition, position, amnezia, &tcp, &udp).await?;
        }
    }
    Ok(())
}
async fn run_trial(
    repetition: usize,
    position: usize,
    amnezia: bool,
    tcp: &[Vec<u8>],
    udp: &[Vec<u8>],
) -> io::Result<()> {
    let profile = profile_name(amnezia);
    let result = timeout(
        Duration::from_secs(60),
        trial(repetition, position + 1, profile, amnezia, (tcp, udp)),
    )
    .await;
    let result = result
        .map_err(|_| io::Error::other("loopback trial exceeded 60 seconds"))
        .and_then(|result| result);
    if let Err(error) = result {
        write_record(json!({
            "kind": "trial_error", "profile": profile, "repetition": repetition,
            "position": position + 1,
            "error": error.to_string(),
        }))?;
        return Err(error);
    }
    Ok(())
}

fn profile_name(amnezia: bool) -> &'static str {
    if amnezia {
        "amneziawg-3.1"
    } else {
        "wireguard"
    }
}

fn report_metadata() -> io::Result<()> {
    let binary = find_blazecore_binary()?.canonicalize()?;
    let harness = std::env::current_exe()?.canonicalize()?;
    let lockfile = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.lock");
    let mut metadata = json!({
    "kind": "metadata",
    "workload": "portable-blazecore-socks5-loopback-ipv4",
    "binary": binary,
    "binary_sha256": sha256(&binary)?,
    "harness_sha256": sha256(&harness)?,
    "harness_lockfile_sha256": sha256(&lockfile)?,
    "os": std::env::consts::OS,
    "arch": std::env::consts::ARCH,
    "child_cpu_ticks_per_second": cpu_ticks_per_second()?,
    "rust_log": std::env::var("RUST_LOG").unwrap_or_else(|_| "debug".to_string()),
    });
    let workload = workload_metadata();
    metadata.as_object_mut().unwrap().extend(workload);
    write_record(metadata)
}
fn workload_metadata() -> serde_json::Map<String, Value> {
    json!({
        "child_worker_threads": 2,
        "repetitions": ORDERS.len(),
        "profile_order": ORDERS.map(|pair| pair.map(profile_name)),
        "tunnel_backends": {"wireguard": "GotaTun", "amneziawg-3.1": "awgtun"},
        "resource_scope": "BlazeCore client and server children, sampled around phases after warmup",
        "child_allocator_metrics": null,
        "throughput_scope": "one copy of verified reply payload bytes per wall second",
        "warmup_per_phase": WARMUP,
        "transactions_per_phase": SAMPLES,
        "payload_seed": SEED,
        "tcp_payload_bytes": TCP_BYTES,
        "udp_payload_bytes": UDP_BYTES,
        "udp_reply_deadline_ms": UDP_DEADLINE.as_millis(),
    }).as_object().unwrap().clone()
}

fn write_record(row: Value) -> io::Result<()> {
    // Stage the full line before writing so status messages cannot split a record.
    let line = format!("wg_loopback {row}\n");
    io::stdout().lock().write_all(line.as_bytes())
}

fn sha256(path: &Path) -> io::Result<String> {
    use std::fmt::Write as _;
    let mut file = std::fs::File::open(path)?;
    let mut context = Context::new(&SHA256);
    let mut buffer = [0; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        context.update(&buffer[..read]);
    }
    let mut encoded = String::with_capacity(64);
    for byte in context.finish().as_ref() {
        write!(encoded, "{byte:02x}").unwrap();
    }
    Ok(encoded)
}

fn seeded_payloads(size: usize) -> Vec<Vec<u8>> {
    let mut rng = StdRng::seed_from_u64(SEED ^ size as u64);
    (0..WARMUP + SAMPLES)
        .map(|index| {
            let mut payload = vec![0; size];
            payload[..8].copy_from_slice(&(index as u64).to_le_bytes());
            rng.fill_bytes(&mut payload[8..]);
            payload
        })
        .collect()
}

type TrialPayloads<'a> = (&'a [Vec<u8>], &'a [Vec<u8>]);

async fn trial(
    repetition: usize,
    position: usize,
    profile: &str,
    amnezia: bool,
    (tcp_payloads, udp_payloads): TrialPayloads<'_>,
) -> io::Result<()> {
    let pair = Pair::start(false, |server, client| configure(server, client, amnezia)).await?;
    let tcp_echo = start_tcp_stream_echo_server("127.0.0.1", 0).await?;
    let udp_echo = start_udp_echo_server_with_suffix("127.0.0.1", 0, b"").await?;
    let mut tcp = connect(pair.entry, target(false, tcp_echo.local_addr().port())).await?;
    let udp = Socks5UdpAssociation::connect("127.0.0.1", pair.entry).await?;
    let destination = target(false, udp_echo.local_addr().port());
    for (index, payload) in tcp_payloads[..WARMUP].iter().enumerate() {
        exchange(&mut tcp, payload).await?;
        warm_udp(&udp, destination, udp_payloads, index).await?;
    }
    let order = (repetition, position);
    let tcp_run = tcp_samples(&mut tcp, &tcp_payloads[WARMUP..]);
    report_phase(order, profile, ("tcp", TCP_BYTES), &pair, tcp_run).await?;
    let udp_run = udp_samples(&udp, destination, udp_payloads);
    report_phase(order, profile, ("udp", UDP_BYTES), &pair, udp_run).await
}

fn configure(server: &mut Value, client: &mut Value, amnezia: bool) {
    server["protocol"]["backend"] = json!("require_userspace");
    server["rules"] = json!([{
        "masks": "198.18.0.1/32", "action": "allow", "override_address": "127.0.0.1:0",
    }]);
    let protocol = &mut client["client_chains"][0]["protocol"];
    protocol["backend"] = json!("require_userspace");
    protocol["allowed_ips"] = json!(["198.18.0.1/32"]);
    #[cfg(not(feature = "amneziawg"))]
    let _ = amnezia;
    #[cfg(feature = "amneziawg")]
    if amnezia {
        let profile = super::super::amnezia_profile();
        server["protocol"]["amnezia"] = profile.clone();
        protocol["amnezia"] = profile;
    }
}

async fn warm_udp(
    socket: &Socks5UdpAssociation,
    destination: SocketAddr,
    payloads: &[Vec<u8>],
    index: usize,
) -> io::Result<()> {
    if udp_reply(socket, destination, payloads, index).await? {
        Ok(())
    } else {
        Err(io::Error::other("UDP warmup reply missed its deadline"))
    }
}

async fn tcp_samples(
    stream: &mut tokio::net::TcpStream,
    payloads: &[Vec<u8>],
) -> io::Result<Vec<Option<f64>>> {
    let mut samples = Vec::with_capacity(payloads.len());
    for payload in payloads {
        let started = Instant::now();
        exchange(stream, payload).await?;
        samples.push(Some(started.elapsed().as_secs_f64() * 1_000_000.0));
    }
    Ok(samples)
}

async fn udp_samples(
    socket: &Socks5UdpAssociation,
    destination: SocketAddr,
    payloads: &[Vec<u8>],
) -> io::Result<Vec<Option<f64>>> {
    let mut samples = Vec::with_capacity(SAMPLES);
    for index in WARMUP..payloads.len() {
        let started = Instant::now();
        let received = udp_reply(socket, destination, payloads, index).await?;
        samples.push(received.then(|| started.elapsed().as_secs_f64() * 1_000_000.0));
    }
    Ok(samples)
}

async fn udp_reply(
    association: &Socks5UdpAssociation,
    destination: SocketAddr,
    payloads: &[Vec<u8>],
    index: usize,
) -> io::Result<bool> {
    let socket = association.socket();
    let relay = association.relay_addr();
    let datagram = encode_udp_datagram(&SocksDestination::Ip(destination), &payloads[index])?;
    assert_eq!(socket.send_to(&datagram, relay).await?, datagram.len());
    let reply = receive_sample(socket, relay, payloads, index);
    timeout(UDP_DEADLINE, reply).await.unwrap_or(Ok(false))
}
async fn receive_sample(
    socket: &tokio::net::UdpSocket,
    relay: SocketAddr,
    payloads: &[Vec<u8>],
    index: usize,
) -> io::Result<bool> {
    let mut received = [0; 2048];
    loop {
        let (length, source) = socket.recv_from(&mut received).await?;
        if source != relay {
            return Err(io::Error::other(
                "UDP reply came from a different SOCKS relay",
            ));
        }
        let payload = decode_udp_datagram(&received[..length])?;
        if payload == payloads[index].as_slice() {
            return Ok(true);
        }
        check_late_reply(payload, &payloads[..index])?;
    }
}
fn check_late_reply(payload: &[u8], earlier: &[Vec<u8>]) -> io::Result<()> {
    // A verified earlier reply remains late and cannot consume this sample.
    if !earlier.iter().any(|sent| payload == sent.as_slice()) {
        return Err(io::Error::other(
            "UDP reply payload did not match a request",
        ));
    }
    Ok(())
}

async fn report_phase(
    (repetition, position): (usize, usize),
    profile: &str,
    (transport, payload_bytes): (&str, usize),
    pair: &Pair,
    run: impl Future<Output = io::Result<Vec<Option<f64>>>>,
) -> io::Result<()> {
    let phase = measure_phase(pair, run).await?;
    let (verified, p50, p99) = latency_summary(&phase.samples);
    let bytes = verified * payload_bytes;
    record_phase(
        (repetition, position),
        profile,
        transport,
        phase,
        (verified, bytes, p50, p99),
    )?;
    if verified == 0 {
        return Err(io::Error::other("no verified replies in measured phase"));
    }
    Ok(())
}
struct Phase {
    elapsed: f64,
    before: Value,
    after: Value,
    samples: Vec<Option<f64>>,
}
fn record_phase(
    (repetition, position): (usize, usize),
    profile: &str,
    transport: &str,
    phase: Phase,
    (verified, bytes, p50, p99): (usize, usize, Option<f64>, Option<f64>),
) -> io::Result<()> {
    let Phase {
        before,
        after,
        elapsed,
        samples,
    } = phase;
    write_record(json!({
        "kind": "sample", "repetition": repetition, "profile": profile, "transport": transport,
        "position": position,
        "phase_wall_seconds": elapsed,
        "reply_rtt_us": samples,
        "replies_verified": verified, "transactions_sent": SAMPLES,
        "reply_deadline_miss_fraction": (SAMPLES - verified) as f64 / SAMPLES as f64,
        "reply_rtt_p50_us": p50,
        "reply_rtt_p99_us": p99,
        "verified_reply_bytes": bytes,
        "goodput_bytes_per_second": bytes as f64 / elapsed,
        "child_usage_before": before, "child_usage_after": after,
    }))
}
fn latency_summary(samples: &[Option<f64>]) -> (usize, Option<f64>, Option<f64>) {
    let mut latencies: Vec<_> = samples.iter().flatten().copied().collect();
    latencies.sort_by(f64::total_cmp);
    let verified = latencies.len();
    let percentile = |rank: usize| {
        (verified * rank)
            .div_ceil(100)
            .checked_sub(1)
            .map(|index| latencies[index])
    };
    (verified, percentile(50), percentile(99))
}

#[cfg(target_os = "linux")]
fn child_usage(pair: &Pair) -> io::Result<Value> {
    use blazecore_test_support::measure::{process_cpu_ticks, process_usage};
    let [client, server] = pair.child_pids();
    let sample = |pid| -> io::Result<Value> {
        let usage = process_usage(pid)?;
        Ok(json!({
            "pid": pid, "rss_kib": usage.rss_kib, "open_fds": usage.fds,
            "cpu_ticks": process_cpu_ticks(pid)?,
        }))
    };
    Ok(json!({"client": sample(client)?, "server": sample(server)?}))
}

#[cfg(windows)]
fn child_usage(pair: &Pair) -> io::Result<Value> {
    let [client, server] = pair.children();
    let sample = |child: &std::process::Child| -> io::Result<Value> {
        let usage = super::windows_process_usage::sample(child)?;
        Ok(json!({
            "pid": child.id(),
            "working_set_bytes": usage.working_set_bytes,
            "cpu_ticks": usage.user_100ns + usage.kernel_100ns,
        }))
    };
    Ok(json!({"client": sample(client)?, "server": sample(server)?}))
}

#[cfg(not(any(target_os = "linux", windows)))]
fn child_usage(_: &Pair) -> io::Result<Value> {
    Ok(Value::Null)
}

#[cfg(target_os = "linux")]
fn cpu_ticks_per_second() -> io::Result<Option<u64>> {
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks <= 0 {
        return Err(io::Error::other("Linux CPU clock ticks unavailable"));
    }
    Ok(Some(ticks as u64))
}

#[cfg(windows)]
fn cpu_ticks_per_second() -> io::Result<Option<u64>> {
    Ok(Some(10_000_000))
}

#[cfg(not(any(target_os = "linux", windows)))]
fn cpu_ticks_per_second() -> io::Result<Option<u64>> {
    Ok(None)
}

async fn measure_phase(
    pair: &Pair,
    run: impl Future<Output = io::Result<Vec<Option<f64>>>>,
) -> io::Result<Phase> {
    let before = child_usage(pair)?;
    let started = Instant::now();
    let samples = run.await?;
    let elapsed = started.elapsed().as_secs_f64();
    let after = child_usage(pair)?;
    assert_eq!(samples.len(), SAMPLES);
    assert!(elapsed > 0.0);
    let phase = Phase {
        elapsed,
        before,
        after,
        samples,
    };
    Ok(phase)
}
