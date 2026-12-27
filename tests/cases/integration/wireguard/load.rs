#[cfg(all(unix, feature = "wireguard"))]
use super::support::udp_echo;
use super::support::{Pair, exchange, target};
#[cfg(all(unix, feature = "wireguard"))]
use blazecore_test_support::wireguard::EchoTargets;
use blazecore_test_support::{socks5::Socks5UdpAssociation, wireguard::connect};
use serde_json::json;
#[cfg(all(unix, feature = "wireguard"))]
use std::sync::Arc;
use std::{io, time::Duration};
use tokio::time::timeout;
#[cfg(all(unix, feature = "wireguard"))]
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Barrier, watch},
    task::JoinSet,
};

#[cfg(all(unix, feature = "wireguard"))]
#[tokio::test]
async fn tcp_and_udp_progress_together_through_direct_and_detoured_endpoints() -> io::Result<()> {
    timeout(Duration::from_secs(90), async {
        for detour in [false, true] {
            for ipv6 in [false, true] {
                let pair = Pair::start(detour, |_, _| {}).await?;
                both_protocols(pair.entry, ipv6).await?;
            }
        }
        Ok(())
    })
    .await?
}

#[cfg(all(unix, feature = "wireguard"))]
#[tokio::test]
async fn stalled_tcp_reader_does_not_starve_udp_or_lose_buffered_data() -> io::Result<()> {
    timeout(Duration::from_secs(60), async {
        for detour in [false, true] {
            let pair = Pair::start(detour, |_, _| {}).await?;
            check_stall(pair.entry).await?;
        }
        Ok(())
    })
    .await?
}

#[cfg(all(unix, feature = "wireguard"))]
#[tokio::test]
async fn udp_connection_burst_and_quota_release_preserve_service() -> io::Result<()> {
    timeout(Duration::from_secs(45), async {
        let echo = EchoTargets::new(false).await?;
        let pair = Pair::start(false, |_, _| {}).await?;
        burst(&pair, &echo).await?;
        drop(pair);
        let pair = Pair::start(false, |_, client| {
            client["client_chains"][0]["protocol"]["resource_limits"] =
                json!({"max_tcp_connections": 1, "max_udp_sessions": 1});
        })
        .await?;
        tcp_quota(&pair, &echo).await?;
        let destination = target(false, echo.udp().port());
        udp_quota(&pair, destination).await?;
        timeout(Duration::from_secs(15), reclaim(&pair, &echo, destination)).await??;
        Ok(())
    })
    .await?
}

#[cfg(windows)]
#[path = "../../support/windows_process_usage.rs"]
mod windows_process_usage;

#[path = "load/loopback_benchmark.rs"]
mod loopback_benchmark;

#[cfg(all(unix, feature = "wireguard"))]
#[path = "load/traffic.rs"]
mod traffic;
#[cfg(all(unix, feature = "wireguard"))]
use traffic::*;
