//! Linux kernel-TUN coverage; requires /dev/net/tun, IPv6 loopback and passwordless sudo.
//! Run with --features privileged-tests --test privileged tun_kernel:: -- --test-threads=1.

#[path = "tun_kernel/offload_failure.rs"]
mod offload_failure;

#[path = "tun_kernel/clash_api.rs"]
mod clash_api;

#[cfg(feature = "wireguard")]
#[path = "tun_kernel/raw_forward.rs"]
mod raw_forward;

use blazecore_test_support::test_fixture::{
    ProcessGuard, RouteGuard, add_route_via_device, start_blazecore_server_with_sudo,
};
use blazecore_test_support::test_servers::{
    start_tcp_stream_echo_server, start_udp_echo_server_with_suffix,
};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{Barrier, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(60);

struct KernelTun {
    _route: RouteGuard,
    _process: ProcessGuard,
    _config: tempfile::NamedTempFile,
    name: String,
    source: IpAddr,
    target: IpAddr,
}

fn run_ip(args: &[&str]) -> io::Result<String> {
    let output = Command::new("sudo")
        .args(["-n", "ip"])
        .args(args)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "sudo -n ip {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

impl KernelTun {
    async fn start(ipv6: bool) -> io::Result<Self> {
        Self::start_options(ipv6, None, 1500, 32768).await
    }

    async fn start_reloadable(ReloadOptions { ipv6, offload }: ReloadOptions) -> io::Result<Self> {
        Self::start_with(ipv6, Some(offload), 1500, 4096, |config| {
            let file = tempfile::Builder::new().suffix(".json").tempfile()?;
            std::fs::write(
                file.path(),
                blazecore_test_support::config::prepare(config)?,
            )?;
            let process = blazecore_test_support::process::spawn_privileged_process(
                std::path::Path::new(env!("CARGO_BIN_EXE_blazecore")),
                "reloadable-tun",
                |command| {
                    command.args(["-t", "2"]).arg(file.path());
                },
            )?;
            Ok((process, file))
        })
        .await
    }

    async fn start_options(
        ipv6: bool,
        offload: Option<bool>,
        mtu: u16,
        tcp_buffer_size: usize,
    ) -> io::Result<Self> {
        Self::start_with(
            ipv6,
            offload,
            mtu,
            tcp_buffer_size,
            start_blazecore_server_with_sudo,
        )
        .await
    }

    async fn start_with(
        ipv6: bool,
        offload: Option<bool>,
        mtu: u16,
        tcp_buffer_size: usize,
        start: impl FnOnce(&str) -> io::Result<(ProcessGuard, tempfile::NamedTempFile)>,
    ) -> io::Result<Self> {
        std::fs::metadata("/dev/net/tun")?;
        let id: u32 = rand::random();
        let name = format!("shcov{id:08x}");
        let addresses = addresses(ipv6, id);
        let config = tun_config(&name, &addresses, offload, mtu, tcp_buffer_size);
        let (process, config) = start(&config)?;
        wait_address(&name, &addresses.management).await?;
        let route = route_tun(ipv6, &name, &addresses)?;
        let tun = Self {
            _route: route,
            _process: process,
            _config: config,
            name,
            source: addresses.source.parse().unwrap(),
            target: addresses.target.parse().unwrap(),
        };
        check_udp(&tun, ipv6, b"ready").await?;
        Ok(tun)
    }

    async fn connect_tcp(&self, port: u16) -> io::Result<TcpStream> {
        let socket = if self.source.is_ipv6() {
            TcpSocket::new_v6()?
        } else {
            TcpSocket::new_v4()?
        };
        socket.bind(SocketAddr::new(self.source, 0))?;
        socket.connect(SocketAddr::new(self.target, port)).await
    }
}

async fn bulk_echo(mut stream: TcpStream, bytes: usize, flow: usize) -> io::Result<()> {
    let data = payload(flow, 0, bytes);
    let (mut reader, mut writer) = stream.split();
    tokio::try_join!(
        async {
            writer.write_all(&data).await?;
            writer.shutdown().await
        },
        async {
            let mut received = vec![0; bytes];
            reader.read_exact(&mut received).await?;
            assert_eq!(received, data);
            assert_eq!(reader.read(&mut [0]).await?, 0);
            io::Result::Ok(())
        }
    )?;
    Ok(())
}

#[tokio::test]
async fn offload_on_off_bulk_dual_stack_and_mtu_variants() -> io::Result<()> {
    timeout(Duration::from_secs(120), async {
        for ipv6 in [false, true] {
            let peer = start_tcp_stream_echo_server(if ipv6 { "::" } else { "0.0.0.0" }, 0).await?;
            for offload in [false, true] {
                for (mtu, buffer) in [(1280, 4096), (1500, 32768), (9000, 131072), (65535, 131072)]
                {
                    bulk_round(ReloadOptions { ipv6, offload }, mtu, buffer, &peer).await?;
                }
            }
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn server_half_close_preserves_client_upload() -> io::Result<()> {
    timeout(TEST_TIMEOUT, async {
        for ipv6 in [false, true] {
            for offload in [false, true] {
                upload(ReloadOptions { ipv6, offload }).await?;
            }
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn reload_removes_tun_and_active_upstreams_without_exiting() -> io::Result<()> {
    timeout(TEST_TIMEOUT, async {
        for ipv6 in [false, true] {
            for offload in [false, true] {
                shutdown(ReloadOptions { ipv6, offload }).await?;
            }
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn reload_recreates_same_named_tun_and_routes_new_connections() -> io::Result<()> {
    timeout(TEST_TIMEOUT, async {
        for ipv6 in [false, true] {
            for offload in [false, true] {
                replace_device(ReloadOptions { ipv6, offload }).await?;
            }
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn link_down_drops_replies_and_recovers_without_restarting() -> io::Result<()> {
    timeout(TEST_TIMEOUT, async {
        for ipv6 in [false, true] {
            for offload in [false, true] {
                recover_link(ReloadOptions { ipv6, offload }).await?;
            }
        }
        Ok(())
    })
    .await?
}

#[tokio::test]
#[ignore = "alternating kernel TUN A/B and idle-socket scaling benchmark; run alone in release mode"]
async fn benchmark_offload_and_idle_scaling() -> io::Result<()> {
    let peer = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
    for idle in [0, 100, 500, 1000] {
        for round in 0..6 {
            benchmark_round(&peer, round, idle).await?;
        }
    }
    Ok(())
}

fn payload(flow: usize, sequence: usize, size: usize) -> Vec<u8> {
    let mut data = vec![0; size];
    for (offset, chunk) in data.chunks_mut(8).enumerate() {
        let value = ((flow as u64) << 48) | ((sequence as u64) << 32) | offset as u64;
        chunk.copy_from_slice(&value.to_be_bytes()[..chunk.len()]);
    }
    if size >= 16 {
        data[..8].copy_from_slice(&(flow as u64).to_be_bytes());
        data[8..16].copy_from_slice(&(sequence as u64).to_be_bytes());
    }
    data
}

async fn udp_exchange(socket: &UdpSocket, target: SocketAddr, data: &[u8]) -> io::Result<()> {
    assert_eq!(socket.send_to(data, target).await?, data.len());
    let mut received = vec![0; data.len() + 1];
    let (length, source) =
        timeout(Duration::from_secs(5), socket.recv_from(&mut received)).await??;
    assert_eq!(source, target);
    assert_eq!(&received[..length], data);
    Ok(())
}

async fn tcp_exchange(stream: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    stream.write_all(data).await?;
    let mut received = vec![0; data.len()];
    stream.read_exact(&mut received).await?;
    assert_eq!(received, data);
    Ok(())
}

async fn tcp_eof(stream: &mut TcpStream) -> io::Result<()> {
    stream.shutdown().await?;
    assert_eq!(
        stream.read(&mut [0]).await?,
        0,
        "surplus TCP data after half-close"
    );
    Ok(())
}

#[tokio::test]
async fn ipv6_udp_and_tcp_roundtrip_through_kernel_tun() -> io::Result<()> {
    timeout(TEST_TIMEOUT, async {
        let udp_peer = start_udp_echo_server_with_suffix("::", 0, b"").await?;
        let tcp_peer = start_tcp_stream_echo_server("::", 0).await?;
        let tun = KernelTun::start(true).await?;
        let socket = UdpSocket::bind(SocketAddr::new(tun.source, 0)).await?;
        let target = SocketAddr::new(tun.target, udp_peer.local_addr().port());
        for (sequence, length) in [0, 1, 64, 1200, 0, 512].into_iter().enumerate() {
            udp_exchange(&socket, target, &payload(1, sequence, length)).await?;
        }
        let mut stream = tun.connect_tcp(tcp_peer.local_addr().port()).await?;
        for sequence in 0..16 {
            tcp_exchange(&mut stream, &payload(2, sequence, 32 * 1024)).await?;
        }
        tcp_eof(&mut stream).await
    })
    .await?
}

#[tokio::test]
async fn sustained_udp_preserves_all_flow_ids() -> io::Result<()> {
    timeout(TEST_TIMEOUT, sustained_load()).await?
}

#[tokio::test]
async fn tcp_and_udp_make_progress_during_overlapping_load() -> io::Result<()> {
    timeout(TEST_TIMEOUT, overlap_load()).await?
}

#[tokio::test]
async fn udp_progresses_while_a_tcp_reader_is_stalled() -> io::Result<()> {
    timeout(TEST_TIMEOUT, stalled_load()).await?
}

#[derive(Clone, Copy)]
struct ReloadOptions {
    ipv6: bool,
    offload: bool,
}

struct Addresses {
    source: String,
    target: String,
    management: String,
    destination: String,
    loopback: &'static str,
}
fn addresses(ipv6: bool, id: u32) -> Addresses {
    if ipv6 {
        let prefix = format!("fdab:{:x}:{:x}", id >> 16, id & 0xffff);
        return Addresses {
            source: format!("{prefix}::1"),
            target: format!("{prefix}::2"),
            management: "10.203.254.1".to_string(),
            destination: format!("{prefix}::2/128"),
            loopback: "[::1]:0",
        };
    }
    let subnet = (id % 250 + 1) as u8;
    Addresses {
        source: format!("10.203.{subnet}.1"),
        target: format!("10.203.{subnet}.2"),
        management: format!("10.203.{subnet}.1"),
        destination: format!("10.203.{subnet}.2/32"),
        loopback: "127.0.0.1:0",
    }
}

fn tun_config(
    name: &str,
    addresses: &Addresses,
    offload: Option<bool>,
    mtu: u16,
    tcp_buffer_size: usize,
) -> String {
    serde_json::json!([{
        "device_name": name,
        "address": addresses.management,
        "netmask": "255.255.255.255",
        "mtu":mtu,
        "segmentation_offload":offload,
        "resource_limits":{"tcp_buffer_size":tcp_buffer_size},
        "rules":[{
            "masks":addresses.destination,"action":"allow","override_address":addresses.loopback,
            "client_chain":[{"protocol":{"type":"direct"}}]
        }]
    }])
    .to_string()
}

async fn wait_address(name: &str, management: &str) -> io::Result<()> {
    timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(addresses) = run_ip(&["-j", "-4", "address", "show", "dev", name]) {
                let devices: serde_json::Value = serde_json::from_str(&addresses).unwrap();
                if devices[0]["addr_info"].as_array().is_some_and(|addresses| {
                    addresses
                        .iter()
                        .any(|address| address["local"] == management)
                }) {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "TUN interface did not appear"))?;
    Ok(())
}

fn route_tun(ipv6: bool, name: &str, addresses: &Addresses) -> io::Result<RouteGuard> {
    let Addresses {
        source,
        target,
        destination,
        ..
    } = addresses;
    install_source(ipv6, name, source)?;
    let route = add_route_via_device(destination, name)?;
    let family = if ipv6 { "-6" } else { "-4" };
    let lookup = run_ip(&["-j", family, "route", "get", target, "from", source])?;
    let routes: serde_json::Value = serde_json::from_str(&lookup)?;
    assert_eq!(routes[0]["dev"], name, "wrong TUN route: {lookup}");
    assert_ne!(routes[0]["type"], "local", "test traffic would bypass TUN");
    Ok(route)
}

fn install_source(ipv6: bool, name: &str, source: &str) -> io::Result<()> {
    if ipv6 {
        run_ip(&[
            "-6",
            "addr",
            "add",
            &format!("{source}/128"),
            "dev",
            name,
            "nodad",
        ])?;
    }
    Ok(())
}

async fn check_udp(tun: &KernelTun, ipv6: bool, payload: &[u8]) -> io::Result<()> {
    // An interface address alone does not establish that the handlers are ready.
    let peer =
        start_udp_echo_server_with_suffix(if ipv6 { "::" } else { "0.0.0.0" }, 0, b"").await?;
    let socket = UdpSocket::bind(SocketAddr::new(tun.source, 0)).await?;
    udp_exchange(
        &socket,
        SocketAddr::new(tun.target, peer.local_addr().port()),
        payload,
    )
    .await?;
    Ok(())
}

async fn finish(jobs: &mut JoinSet<io::Result<()>>) -> io::Result<()> {
    while let Some(result) = jobs.join_next().await {
        result??;
    }
    Ok(())
}

#[path = "tun_kernel/reload.rs"]
mod reload;
use reload::*;

#[path = "tun_kernel/traffic.rs"]
mod traffic;
use traffic::*;

#[path = "tun_kernel/bench.rs"]
mod bench;
use bench::*;
