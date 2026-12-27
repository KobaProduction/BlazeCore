#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "$0")/../.."
source downstream/scripts/cargo-cache.sh
blazecore_use_cargo_cache
if [[ -z ${CARGO_BUILD_TARGET:-} ]]; then
    toolchain=$(blazecore_cache_toolchain)
    export CARGO_BUILD_TARGET=${toolchain#*-}
fi

run_tests() {
  bash .github/require-tests.sh cargo test -p blazecore --locked "$@"
}

run_target() {
  local features=$1 target=$2
  shift 2
  run_tests --features "$features" --test "$target" --verbose "$@" -- --test-threads=1
}

run_rootless() {
  local -a args=(--target x86_64-unknown-linux-gnu --no-default-features --features integration-tests)
  run_tests "${args[@]}" --test integration plain_tcp_relay:: -- --test-threads=1
  run_tests "${args[@]}" --test integration socks5_udp_associate::test_udp_associate_multi_destination -- --exact --test-threads=1
  run_tests "${args[@]}" --test integration fake_dns:: -- --test-threads=1
  run_tests "${args[@]}" --test integration http_host_sniffing:: -- --test-threads=1
  run_tests "${args[@]}" --test integration h2mux::test_h2mux_blazecore_client_to_blazecore_server_with_padding -- --exact --test-threads=1
  run_tests "${args[@]}" --test integration h2mux_backpressure::first_response_survives_one_byte_credit -- --exact --test-threads=1
  run_tests "${args[@]}" --test integration socks::test_blazecore_socks_over_shadowtls -- --exact --test-threads=1
  run_tests "${args[@]}" --test xhttp_interop xhttp::blazecore_default_http_versions_follow_the_transport -- --exact --test-threads=1
  run_tests "${args[@]}" --test ws_early_data -- --test-threads=1
}

run_wire_vectors() (
  local samples
  samples=$(mktemp -d)
  trap 'rm -f -- "$samples/sudoku-rust.json" "$samples/vless-rust.json"; rmdir -- "$samples"' EXIT

  run_tests --lib sudoku_mask:: -- --test-threads=1
  SUDOKU_RUST_VECTORS="$samples/sudoku-rust.json" run_tests --lib export_rust_wire_samples -- --ignored
  (cd "$1" && go run -p 1 "$repo/tests/fixtures/sudoku/xray.go" -verify "$samples/sudoku-rust.json")

  run_tests --lib vless::encryption:: -- --test-threads=1
  VLESS_RUST_VECTORS="$samples/vless-rust.json" run_tests --lib export_rust_encapsulations -- --ignored
  (cd "$1" && go run -p 1 "$repo/tests/fixtures/vless_encryption/generate.go" --verify-rust "$samples/vless-rust.json")
)

repo=$PWD
case "${1-}" in
rootless)
  run_rootless
  ;;
build-peer-tests)
  # Cargo can compile independent test binaries concurrently. Each suite
  # below still runs its own filters and checks for a nonzero test count.
  cargo test -p blazecore --locked --no-run --features optional-peer-tests \
    --lib --test integration --test optional_peer --test ws_early_data \
    --test xhttp_interop --test vless_encryption_interop --test reality_interop
  ;;
kernel-tun)
  run_tests --features privileged-tests --test privileged tun_kernel:: --verbose -- --test-threads=1
  ;;
managed-tun)
  : "${BLAZECORE_RESOLVED_ROOT:?Set BLAZECORE_RESOLVED_ROOT to the root containing lib/systemd/systemd-resolved}"
  run_tests --lib desktop::linux::tests::managed_kernel_capture_and_cleanup -- --ignored --nocapture --test-threads=1
  run_tests --test process_contract config_tooling::check_dry_run_does_not_dispatch_cleanup -- --ignored --nocapture
  ;;
wireguard-peer)
  run_tests --features optional-peer-tests --test optional_peer wireguard -- --ignored --test-threads=1
  ;;
vless-peer)
  run_tests --features optional-peer-tests --test vless_encryption_interop -- --test-threads=1
  ;;
vless-wire-vectors)
  run_wire_vectors "${2:?Pass the path to the pinned Xray source checkout}"
  ;;
vless-stress)
  run_tests --features stress-tests --test stress vless_encryption -- --test-threads=1
  ;;
vless-plain)
  run_tests --features integration-tests --test integration vless -- --test-threads=1
  ;;
reality-peer)
  run_tests --features optional-peer-tests --test reality_interop -- --test-threads=1
  ;;
protocols-mux)
  run_tests --lib --features optional-peer-tests h2mux::h2mux_server_session::singbox_interop_tests::sing_box_padded_goaway_replaces_and_reuses_carrier -- --exact --test-threads=1
  ;;
protocols-xudp)
  run_tests --features stress-tests --test stress vless_xudp_long_lived::test_content_integrity_varying_sizes -- --exact --test-threads=1
  ;;
protocols-anytls)
  run_tests --lib reference_peer_tcp_uot_and_concurrent_session_reuse -- --ignored
  ;;
protocols-quic)
  run_tests --lib --features optional-peer-tests quic_client::interop:: -- --test-threads=1
  ;;
protocols-websocket)
  "${BLAZECORE_TEST_SING_BOX_BIN:?Set the pinned WebSocket sing-box peer}" version
  run_tests --features optional-peer-tests --test ws_early_data -- --test-threads=1
  ;;
local-protocols)
  run_target optional-peer-tests integration
  ;;
optional-peer)
  run_target optional-peer-tests optional_peer
  ;;
xhttp-peer)
  run_target optional-peer-tests xhttp_interop
  ;;
external-dns)
  for filter in dns resolver vless_doh vless_dot; do
    run_target external-network-tests external_network "$filter::"
  done
  ;;
external-proxies)
  for filter in portforward shadowtls; do
    run_target external-network-tests external_network "$filter::"
  done
  run_tests --features external-network-tests --test process_contract remote_rules::public_https -- --test-threads=1
  ;;
external-reality)
  run_target external-network-tests external_network reality::
  ;;
kernel-wireguard)
  run_target privileged-tests privileged wireguard_kernel::
  ;;
*)
  printf 'Unknown Linux verification suite: %s\n' "${1-}" >&2
  exit 2
  ;;
esac
