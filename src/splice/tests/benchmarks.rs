use super::*;
fn cpu_seconds() -> f64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut time) },
        0
    );
    time.tv_sec as f64 + time.tv_nsec as f64 / 1e9
}

pub(super) async fn small() {
    for round in 0..6 {
        let splice = round % 2 == 1;
        latency(splice).await;
    }
}
async fn latency(splice: bool) {
    let (mut left, mut a) = pair(false).await;
    let (mut b, mut right) = pair(false).await;
    let mut samples = Vec::new();
    let (relay, (), ()) = tokio::join!(
        relay(&mut a, &mut b, splice),
        measure(&mut left, &mut samples),
        echo(&mut right)
    );
    relay.unwrap();
    samples.sort_unstable();
    eprintln!(
        "relay_latency splice={splice} p50_ns={} p95_ns={} p99_ns={}",
        samples[5000], samples[9500], samples[9900]
    );
}

async fn measure(left: &mut TcpStream, samples: &mut Vec<u128>) {
    let mut reply = [0; 64];
    for _ in 0..10000 {
        let start = Instant::now();
        left.write_all(&[7; 64]).await.unwrap();
        left.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [7; 64]);
        samples.push(start.elapsed().as_nanos());
    }
    left.shutdown().await.unwrap();
}
async fn echo(right: &mut TcpStream) {
    let mut data = [0; 64];
    while right.read_exact(&mut data).await.is_ok() {
        right.write_all(&data).await.unwrap();
    }
    right.shutdown().await.unwrap();
}

async fn relay(a: &mut TcpStream, b: &mut TcpStream, splice: bool) -> io::Result<()> {
    if splice {
        copy_bidirectional(a, b).await
    } else {
        crate::copy_bidirectional::copy_bidirectional_with_sizes(a, b, false, false, 16384, 16384)
            .await
    }
}
pub(super) async fn throughput() {
    let bytes = 128 * 1024 * 1024;
    for flows in [1, 8, 32] {
        for round in 0..6 {
            let splice = round % 2 == 1;
            run_flows(bytes, flows, splice).await;
        }
    }
}
async fn run_flows(bytes: usize, flows: usize, splice: bool) {
    let cpu = cpu_seconds();
    let start = Instant::now();
    let mut jobs = tokio::task::JoinSet::new();
    for _ in 0..flows {
        jobs.spawn(flow(bytes / flows, splice));
    }
    while let Some(result) = jobs.join_next().await {
        result.unwrap();
    }
    eprintln!(
        "relay_bench flows={flows} splice={splice} seconds={:.6} cpu_seconds={:.6}",
        start.elapsed().as_secs_f64(),
        cpu_seconds() - cpu
    );
}

async fn flow(bytes: usize, splice: bool) {
    let (mut left, mut a) = pair(false).await;
    let (mut b, mut right) = pair(false).await;
    let (relay, sent, received) = tokio::join!(
        relay(&mut a, &mut b, splice),
        send(&mut left, bytes),
        receive(&mut right)
    );
    relay.unwrap();
    sent.unwrap();
    assert_eq!(received.unwrap(), bytes);
}
async fn send(left: &mut TcpStream, bytes: usize) -> io::Result<()> {
    let chunk = vec![73; 64 * 1024];
    for _ in 0..bytes / chunk.len() {
        left.write_all(&chunk).await?;
    }
    left.shutdown().await
}
async fn receive(right: &mut TcpStream) -> io::Result<usize> {
    let mut received = 0;
    let mut chunk = vec![0; 64 * 1024];
    loop {
        let n = right.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        assert!(chunk[..n].iter().all(|v| *v == 73));
        received += n;
    }
    right.shutdown().await?;
    Ok::<_, io::Error>(received)
}
