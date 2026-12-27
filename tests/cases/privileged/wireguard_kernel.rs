//! Requires kernel WireGuard, iproute2, wireguard-tools, util-linux and passwordless sudo.
//! BLAZECORE_TEST_WG_BIN may override the wg executable. Each test owns network/PID namespaces.

use crate::wireguard_support as config;
use blazecore_test_support::test_fixture::vless_protocol;
use blazecore_test_support::{
    port_helper::PortHelper,
    socks5::Socks5UdpAssociation,
    test_fixture::start_blazecore_server,
    wireguard::{ECHO_TCP_BYTES, EchoTargets, connect},
};
use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    future::Future,
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    process::{Command, Stdio},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpSocket, TcpStream, UdpSocket},
    time::timeout,
};

const TCP_BYTES: usize = 512_007;
const PARENT_NETNS: &str = "BLAZECORE_TEST_WG_PARENT_NETNS";
const PARENT_MOUNTNS: &str = "BLAZECORE_TEST_WG_PARENT_MOUNTNS";

#[path = "wireguard_kernel/network.rs"]
mod network;

#[path = "wireguard_kernel/resolution.rs"]
mod resolution;

struct KernelPeer {
    name: &'static str,
}

struct KernelConfig {
    name: &'static str,
    local_key_seed: u8,
    peer_key_seed: u8,
    addresses: [&'static str; 2],
    routes: [&'static str; 2],
    endpoint: Option<SocketAddr>,
}

impl KernelPeer {
    fn start(
        blazecore_server: bool,
        KernelLink { mtu, psk }: KernelLink,
        blazecore_port: u16,
    ) -> io::Result<Self> {
        let endpoint = blazecore_server.then(|| SocketAddr::from(([127, 0, 0, 1], blazecore_port)));
        Self::configured(mtu, psk, kernel_config(blazecore_server, endpoint))
    }

    fn configured(mtu: u16, psk: bool, config: KernelConfig) -> io::Result<Self> {
        let name = config.name;
        run("ip", &["link", "add", name, "type", "wireguard"])?;
        let peer = Self { name };
        apply_wireguard(&config, psk)?;
        run("ip", &["link", "set", name, "mtu", &mtu.to_string(), "up"])?;
        configure_routes(&config)?;
        let link: Value =
            serde_json::from_str(&run("ip", &["-d", "-j", "link", "show", "dev", name])?)?;
        assert_eq!(link[0]["linkinfo"]["info_kind"], "wireguard");
        assert_eq!(link[0]["mtu"], mtu);
        Ok(peer)
    }

    fn port(&self) -> io::Result<u16> {
        wg(&["show", self.name, "listen-port"])?
            .trim()
            .parse()
            .map_err(io::Error::other)
    }

    fn set_preshared_key(&self, peer_key_seed: u8, psk_seed: u8) -> io::Result<()> {
        wg_with_input(
            &[
                "set",
                self.name,
                "peer",
                &config::public(peer_key_seed),
                "preshared-key",
                "/dev/stdin",
            ],
            format!("{}\n", config::key(psk_seed)).as_bytes(),
        )
    }

    fn counters(&self) -> io::Result<[u64; 2]> {
        let output = wg(&["show", self.name, "transfer"])?;
        let fields: Vec<_> = output.split_whitespace().collect();
        assert_eq!(
            fields.len(),
            3,
            "expected exactly one kernel peer: {output}"
        );
        Ok([fields[1].parse().unwrap(), fields[2].parse().unwrap()])
    }

    fn assert_transfer(&self, before: [u64; 2], bytes: usize) -> io::Result<()> {
        let after = self.counters()?;
        for (before, after) in before.into_iter().zip(after) {
            assert!(
                after >= before + bytes as u64,
                "payload bypassed WireGuard: {before} -> {after}, expected {bytes} bytes"
            );
        }
        assert!(self.handshake()? > 0, "no authenticated kernel handshake");
        Ok(())
    }

    fn handshake(&self) -> io::Result<u64> {
        let output = wg(&["show", self.name, "latest-handshakes"])?;
        Ok(output.split_whitespace().nth(1).unwrap().parse().unwrap())
    }

    async fn wait_for_handshake(&self) -> io::Result<()> {
        timeout(Duration::from_secs(10), async {
            let mut tick = tokio::time::interval(Duration::from_millis(25));
            loop {
                tick.tick().await;
                if self.handshake()? > 0 {
                    return Ok(());
                }
            }
        })
        .await?
    }
}

impl Drop for KernelPeer {
    fn drop(&mut self) {
        if let Err(error) = run("ip", &["link", "del", self.name]) {
            eprintln!("kernel WireGuard cleanup: {error}");
        }
    }
}

async fn bulk_echo(mut stream: TcpStream) -> io::Result<()> {
    let payload: Vec<_> = (0..TCP_BYTES).map(|i| (i ^ (i >> 8)) as u8).collect();
    let (mut read, mut write) = stream.split();
    tokio::try_join!(
        async {
            write.write_all(&payload).await?;
            write.shutdown().await
        },
        async {
            let mut response = vec![0; payload.len()];
            read.read_exact(&mut response).await?;
            assert_eq!(response, payload);
            let eof = read.read(&mut [0]).await?;
            assert_eq!(eof, 0, "missing EOF after half-close");
            io::Result::Ok(())
        }
    )?;
    Ok(())
}

#[test]
fn kernel_client_to_blazecore_server() -> io::Result<()> {
    isolated_test(
        "wireguard_kernel::kernel_client_to_blazecore_server",
        run_cases(KernelTopology {
            blazecore_server: true,
            detour: false,
        }),
    )
}

#[test]
fn kernel_reset_half_open_does_not_capture_the_next_connection() -> io::Result<()> {
    isolated_test(
        "wireguard_kernel::kernel_reset_half_open_does_not_capture_the_next_connection",
        async { timeout(Duration::from_secs(15), reset_half_open()).await? },
    )
}

#[test]
fn blazecore_client_to_kernel_server() -> io::Result<()> {
    isolated_test(
        "wireguard_kernel::blazecore_client_to_kernel_server",
        run_cases(KernelTopology {
            blazecore_server: false,
            detour: false,
        }),
    )
}

#[test]
fn blazecore_client_through_outer_chain_to_kernel_server() -> io::Result<()> {
    isolated_test(
        "wireguard_kernel::blazecore_client_through_outer_chain_to_kernel_server",
        run_cases(KernelTopology {
            blazecore_server: false,
            detour: true,
        }),
    )
}

#[test]
fn kernel_client_to_detoured_blazecore_inbound() -> io::Result<()> {
    isolated_test(
        "wireguard_kernel::kernel_client_to_detoured_blazecore_inbound",
        run_cases(KernelTopology {
            blazecore_server: true,
            detour: true,
        }),
    )
}

#[test]
fn kernel_detour_recovers_existing_tcp_and_udp_without_direct_fallback() -> io::Result<()> {
    isolated_test(
        "wireguard_kernel::kernel_detour_recovers_existing_tcp_and_udp_without_direct_fallback",
        run_recovery_case(),
    )
}

#[test]
fn kernel_detoured_tcp_survives_real_rekey() -> io::Result<()> {
    isolated_test(
        "wireguard_kernel::kernel_detoured_tcp_survives_real_rekey",
        run_rekey_case(),
    )
}

#[test]
fn kernel_peers_share_detoured_inbound_without_cross_delivery() -> io::Result<()> {
    isolated_test(
        "wireguard_kernel::kernel_peers_share_detoured_inbound_without_cross_delivery",
        run_multi_peer_case(),
    )
}

#[test]
fn kernel_detour_rejects_wrong_psk_and_recovers_after_correction() -> io::Result<()> {
    isolated_test(
        "wireguard_kernel::kernel_detour_rejects_wrong_psk_and_recovers_after_correction",
        run_psk_rejection_case(),
    )
}

#[derive(Clone, Copy)]
struct KernelLink {
    mtu: u16,
    psk: bool,
}

#[derive(Clone, Copy)]
struct KernelTopology {
    blazecore_server: bool,
    detour: bool,
}

#[derive(Clone, Copy)]
struct KernelCase {
    blazecore_server: bool,
    mtu: u16,
    psk: bool,
    chain: bool,
    ipv6: bool,
    detour: bool,
}

#[derive(Clone, Copy)]
struct TransferRoute {
    blazecore_server: bool,
    ipv6: bool,
    chain: bool,
}

#[derive(Clone, Copy)]
struct TransferFamily {
    blazecore_server: bool,
    ipv6: bool,
}

struct Addresses {
    server: IpAddr,
    chained: IpAddr,
    echo: IpAddr,
}

impl KernelCase {
    fn link(self) -> KernelLink {
        KernelLink {
            mtu: self.mtu,
            psk: self.psk,
        }
    }
    fn family(self) -> TransferFamily {
        TransferFamily {
            blazecore_server: self.blazecore_server,
            ipv6: self.ipv6,
        }
    }
    fn route(self) -> TransferRoute {
        TransferRoute {
            blazecore_server: self.blazecore_server,
            ipv6: self.ipv6,
            chain: self.chain,
        }
    }
}
struct Listeners {
    socks_port: u16,
    vless_port: u16,
    blazecore_port: u16,
}

type Process = (
    blazecore_test_support::process::ProcessGuard,
    tempfile::NamedTempFile,
);
struct Detour {
    _client: Process,
    outer: Process,
    outer_config: String,
    socks_port: u16,
    _ports: PortHelper,
}

#[path = "wireguard_kernel/host.rs"]
mod host;
use host::*;

#[path = "wireguard_kernel/matrix.rs"]
mod matrix;
use matrix::*;

#[path = "wireguard_kernel/transfer.rs"]
mod transfer;
use transfer::*;

#[path = "wireguard_kernel/reset.rs"]
mod reset;
use reset::*;

#[path = "wireguard_kernel/detour.rs"]
mod detour;
use detour::*;

#[path = "wireguard_kernel/peers.rs"]
mod peers;
use peers::*;
