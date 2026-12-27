use super::*;

fn process_ticks(path: std::path::PathBuf, group: i32) -> u64 {
    let file = path.file_name().unwrap().to_string_lossy();
    if !file.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    let Ok(stat) = std::fs::read_to_string(path.join("stat")) else {
        return 0;
    };
    let Some((_, fields)) = stat.rsplit_once(')') else {
        return 0;
    };
    let fields: Vec<_> = fields.split_whitespace().collect();
    if fields.get(2).and_then(|s| s.parse::<i32>().ok()) == Some(group) {
        return fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap();
    }
    0
}

fn process_group_cpu_seconds(process: &ProcessGuard) -> io::Result<f64> {
    let group = process
        .process_group_id()
        .expect("privileged test process group");
    let mut ticks = 0u64;
    for entry in std::fs::read_dir("/proc")? {
        let path = entry?.path();
        ticks += process_ticks(path, group);
    }
    Ok(ticks as f64 / unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64)
}

async fn bench_flows(
    peer: &blazecore_test_support::test_servers::TestServer,
    tun: &KernelTun,
    offload: bool,
    idle: usize,
    flows: usize,
) -> io::Result<()> {
    let mut streams = Vec::new();
    for _ in 0..flows {
        streams.push(tun.connect_tcp(peer.local_addr().port()).await?);
    }
    let cpu = process_group_cpu_seconds(&tun._process)?;
    let start = std::time::Instant::now();
    let mut jobs = JoinSet::new();
    let bytes = 64 * 1024 * 1024;
    for (flow, stream) in streams.into_iter().enumerate() {
        jobs.spawn(bulk_echo(stream, bytes / flows, flow));
    }
    timeout(Duration::from_secs(120), finish(&mut jobs)).await??;
    let elapsed = start.elapsed().as_secs_f64();
    let cpu = process_group_cpu_seconds(&tun._process)? - cpu;
    eprintln!(
        "tun_bench offload={offload} idle={idle} flows={flows} seconds={elapsed:.6} cpu_seconds={cpu:.6} bytes_per_direction={bytes}"
    );

    Ok(())
}

pub(super) async fn benchmark_round(
    peer: &blazecore_test_support::test_servers::TestServer,
    round: usize,
    idle: usize,
) -> io::Result<()> {
    let offload = round % 2 == 1;
    let tun = KernelTun::start_options(false, Some(offload), 1500, 32768).await?;
    let mut idle_sockets = Vec::new();
    for _ in 0..idle {
        let mut stream = tun.connect_tcp(peer.local_addr().port()).await?;
        tcp_exchange(&mut stream, b"idle").await?;
        idle_sockets.push(stream);
    }
    for flows in [1, 8] {
        bench_flows(peer, &tun, offload, idle, flows).await?;
    }
    for mut stream in idle_sockets {
        tcp_exchange(&mut stream, b"reactivated").await?;
        tcp_eof(&mut stream).await?;
    }

    Ok(())
}
