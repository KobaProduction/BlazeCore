use super::*;

pub(super) async fn run() -> fixture::Result {
    let directions = std::env::var("XHTTP_BENCH_DIRECTIONS")
        .unwrap_or_else(|_| "xray-xray,xray-blazecore,blazecore-xray".into());
    for rtt in values("XHTTP_BENCH_RTT_MS", "0,150") {
        for pause in values("XHTTP_BENCH_PAUSE_SECS", "0") {
            for post in values("XHTTP_BENCH_POST_BYTES", "32768,1000000") {
                qualify_batches(&directions, rtt, pause, post).await?;
            }
        }
    }
    Ok(())
}

#[cfg(not(target_has_atomic = "64"))]
use portable_atomic::AtomicU64;
#[cfg(target_has_atomic = "64")]
use std::sync::atomic::AtomicU64;
#[derive(Clone, Copy)]
struct Settings {
    rtt: u64,
    pause: u64,
    post: u64,
    cap: u64,
    sessions: u64,
}
async fn prepare(s: Settings) -> fixture::Result<Fixture> {
    let mut fixture = Fixture::new().await?;
    fixture.post_bytes = s.post as usize;
    fixture.post_interval_ms = 30;
    fixture.latency_ms = s.rtt;
    fixture.server_request_limit = Some(s.cap as usize);
    fixture.h2_window_bytes = std::env::var("XHTTP_BENCH_H2_WINDOW_BYTES")
        .ok()
        .map(|value| value.parse().unwrap());
    Ok(fixture)
}
async fn start(fixture: &Fixture, direction: &str) -> fixture::Result<fixture::Pair> {
    let pair = if direction == "xray-xray" {
        fixture.start_xray_reference().await?
    } else {
        fixture
            .start(fixture::Case {
                peer: Peer::Xray,
                blazecore_client: direction == "blazecore-xray",
                protocol: "vless",
                version: "h2",
                mode: "packet-up",
            })
            .await?
    };
    Ok(pair)
}

async fn sample_rss(
    pids: Vec<u32>,
    peak: std::sync::Arc<AtomicU64>,
    stopped: tokio_util::sync::CancellationToken,
) {
    loop {
        let rss: u64 = pids.iter().filter_map(rss).sum();
        peak.fetch_max(rss, std::sync::atomic::Ordering::Relaxed);
        tokio::select! {
            _ = stopped.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_millis(50)) => {},
        }
    }
}

async fn duplex(
    socks: std::net::SocketAddr,
    size: usize,
    pause: u64,
    session: u64,
) -> std::io::Result<()> {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
    socket2::SockRef::from(&listener).set_recv_buffer_size(65536)?;
    let target = ([127, 0, 0, 1], listener.local_addr()?.port()).into();
    tokio::try_join!(
        receive(listener, size, pause, session),
        transmit(socks, target, size, session)
    )?;
    Ok::<_, std::io::Error>(())
}

async fn receive(
    listener: tokio::net::TcpListener,
    size: usize,
    pause: u64,
    session: u64,
) -> std::io::Result<()> {
    let (socket, _) = listener.accept().await?;
    let (read, mut write) = socket.into_split();
    tokio::try_join!(read_random(read, size, pause, session), async {
        write.write_all(&payload(size, 97)).await
    })?;
    write.write_all(b"!").await?;
    Ok::<_, std::io::Error>(())
}

async fn transmit(
    socks: std::net::SocketAddr,
    target: std::net::SocketAddr,
    size: usize,
    session: u64,
) -> std::io::Result<()> {
    let socket = xray::connect(socks, target).await?;
    let (mut read, mut write) = tokio::io::split(socket);
    tokio::try_join!(
        async { write.write_all(&payload(size, session as usize)).await },
        async {
            let mut bytes = vec![0; size];
            read.read_exact(&mut bytes).await?;
            assert_eq!(bytes, payload(size, 97));
            Ok::<_, std::io::Error>(())
        }
    )?;
    assert_eq!(read.read_u8().await?, b'!');
    Ok::<_, std::io::Error>(())
}

async fn read_random(
    mut read: tokio::net::tcp::OwnedReadHalf,
    size: usize,
    pause: u64,
    session: u64,
) -> std::io::Result<()> {
    let mut bytes = vec![0; size];
    read.read_exact(&mut bytes[..1]).await?;
    tokio::time::sleep(Duration::from_secs(pause)).await;
    read.read_exact(&mut bytes[1..]).await?;
    assert_eq!(bytes, payload(size, session as usize));
    Ok::<_, std::io::Error>(())
}

struct Sampler {
    peak_rss: std::sync::Arc<AtomicU64>,
    stop: tokio_util::sync::CancellationToken,
    sampler: tokio::task::JoinHandle<()>,
}
fn sample(pair: &fixture::Pair) -> Sampler {
    let pids = pair.pids();
    let peak_rss = std::sync::Arc::new(AtomicU64::new(0));
    let peak = peak_rss.clone();
    let stop = tokio_util::sync::CancellationToken::new();
    let stopped = stop.clone();
    let sampler = tokio::spawn(sample_rss(pids, peak, stopped));
    Sampler {
        peak_rss,
        stop,
        sampler,
    }
}
async fn measure(
    s: Settings,
    direction: &str,
    pair: &fixture::Pair,
    fixture: &Fixture,
) -> fixture::Result {
    let sampling = sample(pair);
    let started = std::time::Instant::now();
    let mut transfers = start_transfers(s, pair);
    let result =
        tokio::time::timeout(Duration::from_secs(s.pause + 180), wait_all(&mut transfers)).await;
    sampling.stop.cancel();
    sampling.sampler.await?;
    let elapsed = started.elapsed().as_secs_f64();
    report(
        s,
        direction,
        fixture.h2_window_bytes,
        elapsed,
        (&sampling.peak_rss, matches!(&result, Ok(Ok(())))),
    );
    result??;
    Ok(())
}
fn report(
    s: Settings,
    direction: &str,
    window: Option<usize>,
    elapsed: f64,
    (peak_rss, success): (&AtomicU64, bool),
) {
    let Settings {
        rtt,
        pause,
        post,
        cap,
        sessions,
    } = s;
    eprintln!(
        "XHTTP_QUALIFICATION {}",
        json!({
            "direction":direction,"rtt_ms":rtt,"pause_secs":pause,
            "post_bytes":post,"server_request_cap":cap,"sessions":sessions,
        "blazecore_window_override":window,
            "seconds":elapsed,"duplex_mib_per_sec":32.0 * sessions as f64 / elapsed,
            "peer_peak_rss_kib":peak_rss.load(std::sync::atomic::Ordering::Relaxed),
            "success":success
        })
    );
}

fn values(name: &str, default: &str) -> Vec<u64> {
    std::env::var(name)
        .unwrap_or_else(|_| default.into())
        .split(',')
        .map(|value| value.parse().unwrap())
        .collect()
}

async fn qualify_batches(directions: &str, rtt: u64, pause: u64, post: u64) -> fixture::Result {
    for cap in values("XHTTP_BENCH_REQUEST_CAP", "128") {
        for sessions in values("XHTTP_BENCH_SESSIONS", "1") {
            for direction in directions.split(',') {
                let s = Settings {
                    rtt,
                    pause,
                    post,
                    cap,
                    sessions,
                };
                run_direction(s, direction).await?;
            }
        }
    }

    Ok(())
}

fn rss(pid: &u32) -> Option<u64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status.lines().find_map(|line| {
        line.strip_prefix("VmRSS:")?
            .split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
    })
}

fn start_transfers(s: Settings, pair: &fixture::Pair) -> tokio::task::JoinSet<std::io::Result<()>> {
    let pause = s.pause;
    let sessions = s.sessions;
    let mut transfers = tokio::task::JoinSet::new();
    let size = 16 * 1024 * 1024;
    for session in 0..sessions {
        let socks = pair.socks;
        transfers.spawn(duplex(socks, size, pause, session));
    }
    transfers
}
async fn wait_all(transfers: &mut tokio::task::JoinSet<std::io::Result<()>>) -> fixture::Result {
    while let Some(result) = transfers.join_next().await {
        result??;
    }
    Ok::<_, Box<dyn std::error::Error>>(())
}

async fn run_direction(s: Settings, direction: &str) -> fixture::Result {
    assert!(matches!(
        direction,
        "xray-xray" | "xray-blazecore" | "blazecore-xray"
    ));
    let fixture = prepare(s).await?;
    let pair = start(&fixture, direction).await?;
    measure(s, direction, &pair, &fixture).await?;
    Ok(())
}
