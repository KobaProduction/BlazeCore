use super::*;
use crate::config::xhttp::XhttpLimits;
use serde_json::json;

mod admission;
mod capacity;
mod headers;
mod inactivity;
mod overload;
mod ownership;
mod rejection;
mod reservations;
mod reset;
mod routed;
mod streams;
mod support;
mod transport;
use support::*;
#[tokio::test(start_paused = true)]
async fn unlimited_defaults_admit_past_old_caps_and_reap_orphans() {
    admission::unlimited().await;
}

#[tokio::test]
async fn explicit_session_caps_remain_independent() {
    admission::independent().await;
}

#[tokio::test(start_paused = true)]
async fn pending_session_permits_follow_attachment_rejection_and_expiry() {
    admission::pending().await;
}

#[tokio::test]
async fn global_request_cap_derives_per_session_admission() {
    admission::global().await;
}

#[tokio::test]
async fn global_only_byte_cap_preserves_reordered_headroom() {
    admission::reordered().await;
}

#[tokio::test]
async fn global_only_byte_cap_recovers_after_destination_stall() {
    admission::stall().await;
}

#[tokio::test]
async fn default_h2_connection_admits_250_live_requests() {
    admission::defaults().await;
}

#[tokio::test]
async fn packet_download_eof_releases_the_session() {
    streams::eof().await;
}

#[tokio::test]
async fn download_pipe_can_write_before_reading_a_full_packet() {
    streams::download().await;
}

#[tokio::test]
async fn stream_upload_forwards_without_reserving_global_bytes_twice() {
    streams::forward().await;
}

#[tokio::test(start_paused = true)]
async fn download_eof_allows_bounded_late_stream_upload_attachment() {
    streams::late().await;
}

#[tokio::test]
async fn h3_idle_probes_preserve_stream_one_in_both_directions() {
    streams::idle().await;
}

#[tokio::test]
async fn ended_streaming_sessions_release_idle_request_bodies() {
    streams::ended().await;
}

#[tokio::test(start_paused = true)]
async fn packet_body_timeout_measures_its_own_nonempty_bytes() {
    inactivity::timeout().await;
}

#[tokio::test(start_paused = true)]
async fn packet_admission_survives_a_trickling_predecessor() {
    inactivity::trickle().await;
}

#[tokio::test(start_paused = true)]
async fn queued_packets_ack_before_forwarding_and_full_queue_waits_for_consumption() {
    inactivity::queue().await;
}

#[tokio::test(start_paused = true)]
async fn duplicate_receivers_and_unrelated_activity_do_not_extend_admission() {
    inactivity::duplicates().await;
}

#[tokio::test]
async fn header_and_path_mismatches_return_plain_404s_on_every_version() {
    headers::mismatches().await;
}

#[tokio::test]
async fn header_rejection_precedes_body_polling_and_session_admission() {
    headers::before_admission().await;
}

#[tokio::test]
async fn rejected_requests_preserve_h2_h3_sibling_downloads() {
    headers::siblings().await;
}

#[tokio::test]
async fn session_teardown_errors_preserve_sibling_downloads_on_another_carrier() {
    rejection::teardown().await;
}

#[tokio::test]
async fn errors_are_plain_while_successes_keep_xhttp_headers() {
    rejection::errors().await;
}

#[tokio::test]
async fn known_path_errors_return_http_responses_and_release_resources() {
    rejection::known_path().await;
}

#[tokio::test]
async fn aggregate_request_overflow_refuses_individual_requests() {
    overload::aggregate().await;
}

#[tokio::test]
async fn h3_required_headers_preserve_carrier_when_admission_is_full() {
    overload::required().await;
}

#[tokio::test]
async fn h1_rejection_never_reads_the_body_or_discloses_xhttp_headers() {
    overload::h1().await;
}

#[tokio::test]
async fn unmatched_requests_do_not_disclose_xhttp_headers() {
    overload::unmatched().await;
}

#[tokio::test(start_paused = true)]
async fn h1_slow_packet_body_outlives_its_inactivity_interval() {
    transport::slow_h1().await;
}

#[tokio::test(start_paused = true)]
async fn h2_slow_packet_body_and_empty_data_inactivity() {
    transport::slow_h2().await;
}

#[tokio::test]
async fn h2_params_advertise_wire_settings_with_local_limits() {
    transport::settings().await;
}

#[tokio::test]
async fn h2_encoder_caps_the_peer_header_table_expansion() {
    transport::encoder().await;
}

#[tokio::test(start_paused = true)]
async fn h2_idle_ping_closes_the_connection_without_an_ack() {
    transport::idle_ping().await;
}

#[tokio::test]
async fn h1_incomplete_rejected_bodies_close_the_connection() {
    transport::incomplete().await;
}

#[tokio::test(start_paused = true)]
async fn h1_bodiless_requests_keep_the_connection_alive() {
    transport::bodiless().await;
}

#[tokio::test(start_paused = true)]
async fn h1_packet_connection_survives_idle_between_requests() {
    transport::packets().await;
}

#[tokio::test(start_paused = true)]
async fn tcp_header_deadline_includes_preface_detection() {
    transport::deadline().await;
}

#[tokio::test]
async fn reset_parked_h2_packet_releases_admission_without_closing_session() {
    reset::parked().await;
}

#[tokio::test]
async fn h3_reset_upload_releases_resources_and_keeps_carrier_usable() {
    reset::h3_upload().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_reset_upload_releases_resources_and_keeps_carrier_usable() {
    reset::h2_upload().await;
}

#[tokio::test]
async fn h3_upload_only_reset_releases_request_without_response_read() {
    reset::unread().await;
}

#[tokio::test]
async fn h2_library_body_resets_remain_stream_local() {
    reset::local().await;
}

#[tokio::test]
async fn completed_h2_requests_do_not_consume_stream_admission() {
    reset::completed().await;
}

#[tokio::test]
async fn fragmented_packets_retain_bounded_chunks_and_release_on_close() {
    capacity::fragmentation().await;
}

#[tokio::test(start_paused = true)]
async fn attached_default_window_waits_for_late_predecessors() {
    capacity::window().await;
}

#[tokio::test(start_paused = true)]
async fn far_packet_waiters_expire_without_reserving_bytes() {
    capacity::expiry().await;
}

#[tokio::test]
async fn duplicate_receivers_keep_request_permits_and_leave_head_capacity() {
    capacity::duplicates().await;
}

#[tokio::test]
async fn aggregate_request_limit_refuses_before_creating_another_session() {
    capacity::aggregate().await;
}

#[tokio::test]
async fn packet_admission_precedes_body_buffering_and_cancellation_releases_waiters() {
    capacity::cancellation().await;
}

#[tokio::test]
async fn live_packet_request_limit_applies_across_carriers() {
    capacity::across().await;
}

#[tokio::test]
async fn far_packet_timeout_releases_a_single_stream_carrier() {
    capacity::timeout().await;
}

#[tokio::test]
async fn packet_reordering_duplicates_and_download_ownership() {
    ownership::reorder().await;
}

#[tokio::test(start_paused = true)]
async fn orphan_expiry_and_tombstones_release_admission() {
    ownership::orphan().await;
}

#[tokio::test]
async fn closed_sessions_do_not_consume_live_admission() {
    ownership::closed().await;
}

#[tokio::test]
async fn session_close_between_lookup_and_claim_rejects_both_stream_handles() {
    ownership::claims().await;
}

#[tokio::test(start_paused = true)]
async fn old_download_guard_does_not_close_a_replacement_session() {
    ownership::guard().await;
}

#[tokio::test(start_paused = true)]
async fn closed_packet_cannot_commit_or_close_a_replacement_session() {
    ownership::old_packet().await;
}

#[tokio::test]
async fn queue_exhaustion_oversize_and_stream_conflicts_are_bounded() {
    ownership::conflicts().await;
}

#[tokio::test]
async fn packet_length_is_rejected_before_reading_the_body() {
    ownership::length().await;
}

#[tokio::test]
async fn packet_memory_pressure_waits_for_the_inner_reader() {
    ownership::pressure().await;
}

#[tokio::test]
async fn reordered_packets_leave_memory_for_the_missing_predecessor() {
    ownership::missing().await;
}

#[tokio::test]
async fn contiguous_packets_wait_when_the_post_queue_is_full() {
    ownership::queue().await;
}

#[tokio::test]
async fn reserved_predecessors_admit_successor_bodies() {
    reservations::successors().await;
}

#[tokio::test]
async fn download_attachment_wakes_reserved_predecessor_waiters() {
    reservations::attachment().await;
}

#[tokio::test]
async fn new_packet_reservations_wake_admission_waiters() {
    reservations::wake().await;
}

#[tokio::test]
async fn duplicate_packet_reservations_are_released_on_cancellation() {
    reservations::cancel().await;
}

#[tokio::test]
async fn cancellation_removes_reservation_markers_before_releasing_bytes() {
    reservations::markers().await;
}

#[tokio::test]
async fn attached_duplicate_packets_are_queued_only_once() {
    reservations::duplicate().await;
}

#[tokio::test]
async fn closing_an_idle_h1_download_releases_its_session() {
    reservations::idle().await;
}

#[tokio::test]
async fn stream_one_admission_and_service_drop_release_resources() {
    reservations::drop_service().await;
}

#[tokio::test]
async fn matching_headers_accept_any_configured_value() {
    reservations::tokens().await;
}
