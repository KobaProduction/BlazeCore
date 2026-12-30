use std::{net::SocketAddr, time::Duration};

use blazecore_test_support::{
    socks5::Socks5UdpAssociation,
    test_fixture::{generate_reality_keypair, start_blazecore_server},
    test_servers::{start_tcp_stream_echo_server, start_udp_echo_server_with_suffix},
    xray,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[path = "xhttp_fixture.rs"]
mod fixture;
use fixture::{Fixture, Peer, UUID, port};

#[path = "xhttp_wire.rs"]
mod wire;

fn payload(size: usize, session: usize) -> Vec<u8> {
    (0..size)
        .map(|i| ((i * 31 + i / 251 + session * 73) % 256) as u8)
        .collect()
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_xhttp_uplink_formats_in_both_directions() -> fixture::Result {
    uplink::formats().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_xhttp_packet_get_cookie_query_in_both_directions() -> fixture::Result {
    uplink::packet_get_cookie_query().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_xhttp_default_uplink_cookie_and_long_session_in_both_directions() -> fixture::Result {
    uplink::cookie().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_xhttp_h3_quic_params_in_both_directions() -> fixture::Result {
    uplink::windows().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_xhttp_h3_bbr_profiles_in_both_directions() -> fixture::Result {
    uplink::profiles().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_xhttp_h3_force_brutal_paces_blazecore_in_both_roles() -> fixture::Result {
    uplink::pacing().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_xhttp_h3_disable_stateless_reset_in_both_roles() -> fixture::Result {
    uplink::reset().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_xhttp_h3_chrome_initial_profile() -> fixture::Result {
    uplink::chrome().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_xhttp_xmux_rotates_packet_carriers_in_both_directions() -> fixture::Result {
    uplink::rotate().await
}

async fn exchange(
    socks: SocketAddr,
    target: SocketAddr,
    session: usize,
) -> std::io::Result<tokio::net::TcpStream> {
    let mut stream = xray::connect(socks, target).await?;
    for size in [1, 32768, 512 * 1024 + 17] {
        let data = payload(size, session);
        let mut response = vec![0; size];
        let (mut read, mut write) = stream.split();
        tokio::try_join!(write.write_all(&data), read.read_exact(&mut response))?;
        assert_eq!(data, response, "session {session}, {size} bytes");
    }
    // Packet mode has no upload FIN; streaming peers may couple their halves.
    stream.shutdown().await?;
    Ok(stream)
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn split_download_uses_its_own_endpoint_with_xray() -> fixture::Result {
    download::endpoints().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn split_download_from_xray_reaches_the_same_blazecore_session() -> fixture::Result {
    download::shared_session().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn split_download_uses_its_own_quic_endpoint_with_xray() -> fixture::Result {
    download::quic().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn split_download_negotiates_independent_tls_and_http_with_xray() -> fixture::Result {
    download::tls().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn split_download_over_h3_with_xray_tcp_upload() -> fixture::Result {
    download::h3().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_xhttp_sequence_metadata_in_both_directions() -> fixture::Result {
    uplink::sequence().await
}

#[tokio::test]
async fn blazecore_to_blazecore_modes_and_transports() -> fixture::Result {
    matrix_peer(
        Peer::BlazeCore,
        true,
        "vless",
        &["plain", "h2c", "h1", "h2", "h3", "reality"],
    )
    .await
}

#[tokio::test]
async fn blazecore_default_http_versions_follow_the_transport() -> fixture::Result {
    matrix::default_versions().await
}

#[tokio::test]
async fn udp_datagrams_cross_post_boundaries_without_mixing_associations() -> fixture::Result {
    fragmented_udp(&[
        (Peer::BlazeCore, true),
        #[cfg(feature = "optional-peer-tests")]
        (Peer::Xray, true),
        #[cfg(feature = "optional-peer-tests")]
        (Peer::Xray, false),
    ])
    .await
}

#[tokio::test]
async fn tcp_prefix_and_quic_suffix_chains_carry_tcp_and_udp() -> fixture::Result {
    mixed_transport_chain(&[
        (Peer::BlazeCore, false),
        #[cfg(feature = "optional-peer-tests")]
        (Peer::Xray, false),
        (Peer::BlazeCore, true),
    ])
    .await
}

async fn assert_rejected(socks: SocketAddr, target: SocketAddr) -> fixture::Result {
    let rejected = tokio::time::timeout(Duration::from_secs(5), async {
        let mut stream = match xray::connect(socks, target).await {
            Ok(stream) => stream,
            Err(_) => return true,
        };
        if stream.write_all(b"must not reach target").await.is_err() {
            return true;
        }
        matches!(stream.read(&mut [0]).await, Ok(0) | Err(_))
    })
    .await?;
    assert!(rejected, "rejected connection delivered application data");
    Ok(())
}

#[tokio::test]
async fn blazecore_backpressure_cancellation_and_churn() -> fixture::Result {
    for version in ["h2", "h3"] {
        pressure(Peer::BlazeCore, true, version).await?;
    }
    Ok(())
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_backpressure_cancellation_and_churn() -> fixture::Result {
    for blazecore_client in [true, false] {
        for version in ["h2", "h3"] {
            pressure(Peer::Xray, blazecore_client, version).await?;
        }
    }
    Ok(())
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_h2_packet_inactivity_bounds_permanent_stalls() -> fixture::Result {
    stalls::inactivity().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_h2_default_byte_budgets_stalled_upload() -> fixture::Result {
    xray_stalled_upload("h2", None).await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_h3_default_byte_budgets_stalled_upload() -> fixture::Result {
    xray_stalled_upload("h3", None).await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_h2_explicit_request_cap_stalled_upload() -> fixture::Result {
    xray_stalled_upload("h2", Some(128)).await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_h2_packet_upload_survives_peer_stalls_with_default_limits() -> fixture::Result {
    pressure_with_limits(
        Peer::Xray,
        PressureOptions {
            blazecore_client: true,
            tight: false,
        },
        "h2",
    )
    .await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn h1_packet_upload_survives_peer_stalls() -> fixture::Result {
    pressure_with_limits(
        Peer::Xray,
        PressureOptions {
            blazecore_client: true,
            tight: false,
        },
        "h1",
    )
    .await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
#[ignore = "real-peer throughput and stall qualification; configure XHTTP_BENCH_* sweeps"]
async fn packet_up_throughput_and_stall_qualification() -> fixture::Result {
    qualification::run().await
}

#[tokio::test]
async fn wrong_credentials_never_reach_the_destination() -> fixture::Result {
    reject_wrong_credentials(&[
        (Peer::BlazeCore, true),
        #[cfg(feature = "optional-peer-tests")]
        (Peer::Xray, true),
        #[cfg(feature = "optional-peer-tests")]
        (Peer::Xray, false),
    ])
    .await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_client_matching_headers() -> fixture::Result {
    auth::matching_headers().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn blazecore_client_xray_server_all_modes_and_versions()
-> Result<(), Box<dyn std::error::Error>> {
    matrix_peer(
        Peer::Xray,
        true,
        "vless",
        &["h1", "h2", "h3", "plain", "h2c"],
    )
    .await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_client_blazecore_server_all_modes_and_versions()
-> Result<(), Box<dyn std::error::Error>> {
    matrix_peer(
        Peer::Xray,
        false,
        "vless",
        &["h1", "h2", "h3", "plain", "reality"],
    )
    .await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn trojan_transport_independence() -> Result<(), Box<dyn std::error::Error>> {
    matrix_peer(
        Peer::Xray,
        true,
        "trojan",
        &["h1", "h2", "h3", "plain", "h2c", "reality"],
    )
    .await?;
    matrix_peer(
        Peer::Xray,
        false,
        "trojan",
        &["h1", "h2", "h3", "plain", "reality"],
    )
    .await
}

#[tokio::test]
async fn blazecore_reality_client_and_udp_through_a_tcp_prefix()
-> Result<(), Box<dyn std::error::Error>> {
    security::reality_prefix().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn xray_packet_upload_survives_a_slow_consumer() -> Result<(), Box<dyn std::error::Error>> {
    slow_upload::run().await
}

#[tokio::test]
async fn xhttp_tls_and_quic_enforce_key_exchange_allowlists()
-> Result<(), Box<dyn std::error::Error>> {
    security::allowlists().await
}

#[cfg(feature = "optional-peer-tests")]
#[tokio::test]
async fn blazecore_client_xray_reality_server() -> Result<(), Box<dyn std::error::Error>> {
    matrix_peer(Peer::Xray, true, "vless", &["reality"]).await
}

#[derive(Clone, Copy)]
struct PressureOptions {
    blazecore_client: bool,
    tight: bool,
}

#[cfg(feature = "optional-peer-tests")]
#[path = "xhttp_integration/uplink.rs"]
mod uplink;

#[cfg(feature = "optional-peer-tests")]
#[path = "xhttp_integration/download.rs"]
mod download;

#[path = "xhttp_integration/matrix.rs"]
mod matrix;
use matrix::fragmented_udp;
use matrix::matrix_peer;
use matrix::mixed_transport_chain;

#[path = "xhttp_integration/pressure.rs"]
mod pressure;
use pressure::{pressure, pressure_with_limits};
#[cfg(feature = "optional-peer-tests")]
#[path = "xhttp_integration/stalls.rs"]
mod stalls;
#[cfg(feature = "optional-peer-tests")]
use stalls::xray_stalled_upload;

#[cfg(feature = "optional-peer-tests")]
#[path = "xhttp_integration/qualification.rs"]
mod qualification;

#[path = "xhttp_integration/auth.rs"]
mod auth;
use auth::reject_wrong_credentials;

#[path = "xhttp_integration/security.rs"]
mod security;

#[cfg(feature = "optional-peer-tests")]
#[path = "xhttp_integration/slow_upload.rs"]
mod slow_upload;
