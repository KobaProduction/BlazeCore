use std::{
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use serde_json::json;
use tokio::time::{self, Instant};

use super::{probe_tcp, probe_udp};

#[cfg(target_os = "linux")]
#[path = "core_cpu.rs"]
mod core_cpu;

const MAX_WARMUP: usize = 16;
const MAX_SAMPLES: usize = 64;
const RUN_TIMEOUT: Duration = Duration::from_secs(15);
const TRANSACTION_TIMEOUT: Duration = Duration::from_secs(3);
const SUSTAINED_WINDOW: Duration = Duration::from_secs(10);
const MAX_SUSTAINED_SAMPLES: usize = 250_000;

pub(super) async fn run(
    mode: &str,
    source: IpAddr,
    peer: SocketAddr,
    warmup: usize,
    samples: usize,
) -> io::Result<()> {
    if !(1..=MAX_WARMUP).contains(&warmup) || !(1..=MAX_SAMPLES).contains(&samples) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "measurement requires 1–16 warmups and 1–64 samples",
        ));
    }
    let protocol = mode.strip_prefix("measure-").unwrap();
    let deadline = Instant::now() + RUN_TIMEOUT;
    for _ in 0..warmup {
        measure(protocol, source, peer, deadline).await?;
    }
    run_samples(protocol, source, peer, deadline, samples).await
}

fn sample_start(deadline: Instant) -> io::Result<Instant> {
    let started = Instant::now();
    if started >= deadline {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "measurement deadline expired",
        ));
    }
    Ok(started)
}

async fn run_samples(
    protocol: &str,
    source: IpAddr,
    peer: SocketAddr,
    deadline: Instant,
    samples: usize,
) -> io::Result<()> {
    let mut failed = false;
    for seq in 1..=samples {
        let started = sample_start(deadline)?;
        let result = measure(protocol, source, peer, deadline).await;
        let elapsed_ns = started.elapsed().as_nanos() as u64;
        failed |= result.is_err();
        write_sample(seq, protocol, elapsed_ns, result)?;
    }
    if failed {
        return Err(io::Error::other(
            "one or more measured echo transactions failed",
        ));
    }
    Ok(())
}

pub(super) async fn sustain(
    mode: &str,
    source: IpAddr,
    peer: SocketAddr,
    warmup: usize,
) -> io::Result<()> {
    validate_warmup(warmup)?;
    let protocol = mode.strip_prefix("sustain-").unwrap();
    let warmup_deadline = Instant::now() + RUN_TIMEOUT;
    for _ in 0..warmup {
        measure(protocol, source, peer, warmup_deadline).await?;
    }
    let mut window = Window::default();
    #[cfg(target_os = "linux")]
    let cpu_window = core_cpu::Window::start()?;
    let started = Instant::now();
    let deadline = started + SUSTAINED_WINDOW;
    measure_window(protocol, source, peer, deadline, &mut window).await?;
    let elapsed_ns = started.elapsed().as_nanos() as u64;
    #[cfg(target_os = "linux")]
    let cpu = cpu_window.map(core_cpu::Window::finish).transpose()?;
    #[cfg(not(target_os = "linux"))]
    let cpu = None::<serde_json::Value>;
    report(window, protocol, warmup, elapsed_ns, cpu)
}

fn validate_warmup(warmup: usize) -> io::Result<()> {
    if !(1..=MAX_WARMUP).contains(&warmup) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sustained measurement requires 1–16 warmups",
        ));
    }
    Ok(())
}

async fn measure(
    protocol: &str,
    source: IpAddr,
    peer: SocketAddr,
    deadline: Instant,
) -> io::Result<usize> {
    let limit = (Instant::now() + TRANSACTION_TIMEOUT).min(deadline);
    time::timeout_at(limit, echo(protocol, source, peer)).await?
}

async fn echo(protocol: &str, source: IpAddr, peer: SocketAddr) -> io::Result<usize> {
    match protocol {
        "tcp" => probe_tcp(source, peer).await,
        "udp" => probe_udp(source, peer).await,
        _ => Err(super::usage()),
    }
}

fn write_sample(
    seq: usize,
    protocol: &str,
    elapsed_ns: u64,
    result: io::Result<usize>,
) -> io::Result<()> {
    let (verified_bytes, error) = match result {
        Ok(bytes) => (bytes, None),
        Err(error) => (0, Some(error.to_string())),
    };
    let row = json!({
        "seq": seq,
        "protocol": protocol,
        "verified_bytes": verified_bytes,
        "elapsed_ns": elapsed_ns,
        "outcome": if error.is_some() { "error" } else { "ok" },
        "error": error,
    });
    writeln!(io::stdout().lock(), "{row}")
}

#[derive(Default)]
struct Window {
    latencies: Vec<u64>,
    verified_bytes: u64,
    window_cutoff: bool,
}
async fn measure_window(
    protocol: &str,
    source: IpAddr,
    peer: SocketAddr,
    deadline: Instant,
    window: &mut Window,
) -> io::Result<()> {
    while Instant::now() < deadline {
        if !sample(protocol, source, peer, deadline, window).await? {
            window.window_cutoff = true;
            break;
        }
    }
    Ok(())
}
async fn sample(
    protocol: &str,
    source: IpAddr,
    peer: SocketAddr,
    deadline: Instant,
    window: &mut Window,
) -> io::Result<bool> {
    check_sample_limit(window)?;
    let transaction_start = Instant::now();
    let limit = (transaction_start + TRANSACTION_TIMEOUT).min(deadline);
    let bytes = match time::timeout_at(limit, echo(protocol, source, peer)).await {
        Err(_) if limit == deadline => return Ok(false),
        result => result??,
    };
    let completed = Instant::now();
    if completed >= deadline {
        return Ok(false);
    }
    window.verified_bytes += bytes as u64;
    window
        .latencies
        .push((completed - transaction_start).as_nanos() as u64);
    Ok(true)
}

fn check_sample_limit(window: &Window) -> io::Result<()> {
    if window.latencies.len() == MAX_SUSTAINED_SAMPLES {
        return Err(io::Error::other(
            "sustained measurement exceeded the sample cap",
        ));
    }
    Ok(())
}

fn report(
    mut window: Window,
    protocol: &str,
    warmup: usize,
    elapsed_ns: u64,
    cpu: Option<serde_json::Value>,
) -> io::Result<()> {
    sort_samples(&mut window)?;
    let latencies = window.latencies;
    // Nearest rank over every fully verified transaction in the measured window.
    let percentile = |p: usize| latencies[(latencies.len() * p).div_ceil(100) - 1];
    let row = json!({
        "protocol": protocol,
        "warmups": warmup,
        "verified_bytes": window.verified_bytes,
        "completed_transactions": latencies.len(),
        "elapsed_ns": elapsed_ns,
        "window_ns": SUSTAINED_WINDOW.as_nanos() as u64,
        "window_cutoff": window.window_cutoff,
        "latency_p50_ns": percentile(50),
        "latency_p95_ns": percentile(95),
        "latency_p99_ns": percentile(99),
        "outcome": "ok",
    });
    emit_report(row, cpu)
}

fn emit_report(mut row: serde_json::Value, cpu: Option<serde_json::Value>) -> io::Result<()> {
    if let Some(cpu) = cpu {
        row["core_cpu"] = cpu;
    }
    writeln!(io::stdout().lock(), "{row}")
}

fn sort_samples(window: &mut Window) -> io::Result<()> {
    let latencies = &mut window.latencies;
    if latencies.is_empty() {
        return Err(io::Error::other(
            "no verified transactions in sustained measurement",
        ));
    }
    latencies.sort_unstable();
    Ok(())
}
