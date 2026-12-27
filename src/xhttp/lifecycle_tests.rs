use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use bytes::Bytes;
use http::{Request, Response};
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{
    client::Client,
    stream::{Body, Memory, Tasks, pipe},
};
use crate::{
    address::NetLocation,
    async_stream::AsyncStream,
    config::xhttp::{XhttpClientConfig, XhttpMode, XhttpVersion},
    resources::Budget,
    tcp::carrier_dialer::{CarrierDialer, RouteKey},
};

#[derive(Debug)]
struct Dialer {
    address: SocketAddr,
    key: RouteKey,
    opens: AtomicUsize,
}

#[async_trait]
impl CarrierDialer for Dialer {
    fn route_key(&self) -> &RouteKey {
        &self.key
    }
    async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>> {
        self.opens.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(
            tokio::net::TcpStream::connect(self.address).await?,
        ))
    }
}

fn client(version: XhttpVersion) -> Arc<Client> {
    let config: XhttpClientConfig = serde_json::from_value(serde_json::json!({
        "mode":"stream-one", "limits":{"response_header_timeout_secs":1},
        "pool":{"max_connections":2,"idle_timeout_secs":1},
        "protocol":{"type":"socks"}
    }))
    .unwrap();
    configured_client(config, version, XhttpMode::StreamOne)
}

fn configured_client(
    config: XhttpClientConfig,
    version: XhttpVersion,
    mode: XhttpMode,
) -> Arc<Client> {
    Arc::new(
        Client::new(
            crate::config::test_support::Inline::inline(config),
            NetLocation::from_str("localhost:80", None).unwrap(),
            version,
            mode,
        )
        .unwrap(),
    )
}

mod activity;
mod admission;
mod allocation;
mod echo;
mod h1;
mod h3_sessions;
mod lanes;
mod packets;
mod pipeline;
mod pool;
mod quic;
mod shutdown;
mod watchdog;
use echo::echo_peer;
use quic::quic_pair_with_window;
type Listener = tokio::net::TcpListener;
type Respond = h2::server::SendResponse<Bytes>;
type Pair = (
    crate::tcp::carrier_dialer::QuicCarrier,
    quinn::Connection,
    quinn::Endpoint,
);
type Driver = h3::server::Connection<h3_quinn::Connection, Bytes>;
type H3Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
pub(super) async fn quic_pair(limit: u32) -> Pair {
    quic_pair_with_window(limit, None).await
}
fn dial(address: SocketAddr, key: usize) -> Arc<Dialer> {
    Arc::new(Dialer {
        address,
        key: RouteKey(vec![key]),
        opens: AtomicUsize::new(0),
    })
}
async fn listen() -> (Listener, SocketAddr) {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
    let address = SocketAddr::from(([127, 0, 0, 1], listener.local_addr().unwrap().port()));
    (listener, address)
}
fn memory() -> Memory {
    Memory::new(Arc::new(Budget::new(Some(1024 * 1024))), Some(1024 * 1024))
}

#[tokio::test]
async fn delayed_headers_half_close_and_pool_isolation() {
    pool::isolation().await;
}

#[tokio::test]
async fn h2_streaming_early_responses_preserve_download_tails() {
    pool::early().await;
}

#[tokio::test]
async fn idle_routes_are_evicted_and_failed_dials_do_not_fill_the_pool() {
    pool::eviction().await;
}

#[tokio::test]
async fn carrier_idle_timeout_starts_after_the_last_session_finishes() {
    pool::idle().await;
}

#[tokio::test]
async fn draining_carriers_keep_their_physical_pool_slots_until_tails_finish() {
    pool::draining().await;
}

#[tokio::test]
async fn h2_goaway_retires_carrier_without_closing_active_response() {
    pool::goaway().await;
}

#[tokio::test]
async fn rejected_and_delayed_response_errors_reach_reader() {
    pool::errors().await;
}

#[tokio::test]
async fn client_download_does_not_reserve_the_same_bytes_twice() {
    pool::budget().await;
}

#[tokio::test]
async fn sent_packet_releases_bytes_before_acknowledgement() {
    pipeline::sent().await;
}

#[tokio::test]
async fn packet_upload_pipelines_written_requests_before_acknowledgement() {
    pipeline::limits().await;
}

#[tokio::test]
async fn xmux_packet_rotation_keeps_one_request_budget_across_inflight_uploads() {
    pipeline::rotation().await;
}

#[tokio::test]
async fn client_aggregate_packet_limit_releases_capacity_after_session_cancellation() {
    pipeline::aggregate().await;
}

#[tokio::test]
async fn packet_lanes_reacquire_after_h2_goaway() {
    lanes::goaway().await;
}

#[tokio::test]
async fn h2_header_timeout_retires_the_carrier() {
    lanes::headers().await;
}

#[tokio::test]
async fn client_accepts_server_padding_wider_than_its_own_range() {
    lanes::padding().await;
}

#[tokio::test]
async fn packet_bursts_release_opportunistic_request_lanes() {
    lanes::bursts().await;
}

#[tokio::test]
async fn packet_shutdown_preserves_an_active_download_tail() {
    shutdown::tail().await;
}

#[tokio::test]
async fn packet_download_idle_timeout_starts_after_upload_and_resets_on_progress() {
    shutdown::idle().await;
}

#[tokio::test]
async fn packet_shutdown_waits_for_acknowledgement() {
    shutdown::ack().await;
}

#[tokio::test(start_paused = true)]
async fn h1_packet_upload_inactivity_and_deferred_ack() {
    watchdog::h1().await;
}

#[tokio::test(start_paused = true)]
async fn h1_abandoned_packet_fails_without_waiting_for_inactivity() {
    watchdog::abandoned().await;
}

#[tokio::test(start_paused = true)]
async fn h2_packet_fin_is_on_the_last_payload_frame() {
    watchdog::fin().await;
}

#[tokio::test(start_paused = true)]
async fn h2_packet_upload_inactivity_and_early_or_deferred_ack() {
    watchdog::h2().await;
}

#[tokio::test]
async fn h1_waiting_packet_ack_does_not_consume_another_sessions_connections() {
    admission::waiting().await;
}

#[tokio::test]
async fn h2_paused_downloads_leave_credit_for_an_admitted_session() {
    admission::paused().await;
}

#[tokio::test]
async fn h2_download_admission_is_opt_in_even_with_small_byte_caps() {
    admission::opt_in().await;
}

#[tokio::test]
async fn h2_download_admission_spills_refuses_and_recovers_without_blocking_uploads() {
    admission::spills().await;
}

#[tokio::test]
async fn h1_xmux_reuses_completed_uploads_and_evicts_them_for_other_routes() {
    h1::reuse().await;
}

#[tokio::test]
async fn h1_packet_lookahead_batches_without_pipelining_or_bypassing_drain() {
    h1::batch().await;
}

#[tokio::test]
async fn h1_capped_packet_upload_preserves_ack_gating_and_partial_batch_progress() {
    h1::capped().await;
}

#[tokio::test]
async fn h1_packet_lookahead_discards_staging_on_ack_error_or_cancellation() {
    h1::discard().await;
}

#[tokio::test]
async fn h1_capped_upload_leaves_existing_headroom_for_download_before_ack() {
    h1::headroom().await;
}

#[tokio::test]
async fn h1_split_lanes_dial_concurrently_and_release_admission_on_failure() {
    h1::split().await;
}

#[tokio::test]
async fn default_xmux_opens_three_carriers_and_reuses_them() {
    h1::xmux().await;
}

#[tokio::test]
async fn url_test_pooled_h2_sessions_record_carrier_demand() {
    activity::pooled().await;
}

#[tokio::test]
async fn url_test_h1_packet_redials_preserve_activity_context_without_replay() {
    activity::redials().await;
}

#[tokio::test]
async fn tiny_writes_bound_packet_fragments_without_losing_bytes() {
    packets::tiny().await;
}

#[tokio::test]
async fn packet_pacing_stages_more_than_one_pipe_without_serializing_flushes() {
    packets::pacing().await;
}

#[tokio::test]
async fn split_requests_share_service_across_listener_addresses() {
    packets::shared().await;
}

#[tokio::test]
async fn h3_packet_fin_does_not_write_frames_after_the_payload() {
    quic::fin().await;
}

#[tokio::test]
async fn h3_packet_upload_inactivity_and_early_or_deferred_ack() {
    quic::ack().await;
}

#[tokio::test]
async fn h3_stalled_packet_replacement_keeps_polling_other_acknowledgements() {
    quic::stalled().await;
}

#[tokio::test]
async fn h3_unused_stream_reservations_reset_without_transmitting_requests() {
    h3_sessions::reservations().await;
}

#[tokio::test]
async fn h3_empty_data_preserves_request_and_response_bodies() {
    h3_sessions::empty().await;
}

#[tokio::test]
async fn h3_goaway_preserves_active_response_and_refuses_new_reservations() {
    h3_sessions::goaway().await;
}

#[tokio::test]
async fn h3_idle_upload_observes_stop_sending_without_closing_the_carrier() {
    h3_sessions::stop().await;
}

#[tokio::test]
async fn split_allocation_rolls_back_without_partial_batch_deadlock() {
    allocation::rollback().await;
}

#[tokio::test]
async fn stalled_route_dials_do_not_block_other_routes_or_leak_slots_on_cancel() {
    allocation::stalled().await;
}

#[tokio::test]
async fn h3_response_timeout_does_not_replay_the_request() {
    h3_sessions::timeout().await;
}
