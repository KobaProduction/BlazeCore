#!/usr/bin/env bash
set -euo pipefail
shopt -s inherit_errexit

cd -- "$(dirname -- "$0")/../.."
cache=${BLAZECORE_TEST_PEERS_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/blazecore-test-peers}
mkdir -p -- "$cache"
# Limit the running reference peers separately from compilation.
go_build_jobs=${GOMAXPROCS:-2}
export GOTOOLCHAIN=go1.27.3 GOMAXPROCS=1
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}

checks() {
  bash downstream/scripts/test-linux.sh "$@"
}

release_peer() (
  local repository=$1 tag=$2 asset=$3 sha=$4 member=$5
  local directory="$cache/$sha"
  mkdir -p -- "$directory"
  flock 9
  if [[ ! -x "$directory/peer" ]]; then
    local staging
    staging=$(mktemp -d "$directory/.download.XXXXXX")
    trap 'rm -f -- "$staging/archive" "$staging/peer"; rmdir -- "$staging"' EXIT
    curl -fsSL --retry 3 "https://github.com/$repository/releases/download/$tag/$asset" -o "$staging/archive"
    printf '%s  %s\n' "$sha" "$staging/archive" | sha256sum --check --strict >&2 || exit 1
    case "$asset" in
    *.tar.gz) tar -xOzf "$staging/archive" "$member" >"$staging/peer" ;;
    *.tar.xz) tar -xOJf "$staging/archive" "$member" >"$staging/peer" ;;
    *.zip) unzip -p "$staging/archive" "$member" >"$staging/peer" ;;
    *.gz) gzip -dc "$staging/archive" >"$staging/peer" ;;
    *)
      printf 'Unsupported test peer archive: %s\n' "$asset" >&2
      exit 2
      ;;
    esac
    test -s "$staging/peer"
    chmod +x "$staging/peer"
    mv -- "$staging/peer" "$directory/peer"
  fi
  printf '%s\n' "$directory/peer"
) 9>"$cache/.release-lock"

sing_box_release() {
  local version=$1 sha=$2
  release_peer SagerNet/sing-box "v$version" "sing-box-$version-linux-amd64.tar.gz" "$sha" "sing-box-$version-linux-amd64/sing-box"
}

use_sing_box() {
  BLAZECORE_TEST_SING_BOX_BIN=$(sing_box_release 1.14.1 12cb2816b52febb356f6a885b740cc8758c3f30b8ae0ca8edba80f0d2d35343f)
  export BLAZECORE_TEST_SING_BOX_BIN
}

use_xray_release() {
  BLAZECORE_TEST_XRAY_VERSION=26.11.9
  BLAZECORE_TEST_XRAY_BIN=$(release_peer XTLS/Xray-core "v$BLAZECORE_TEST_XRAY_VERSION" Xray-linux-64.zip \
    b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82 xray)
  export BLAZECORE_TEST_XRAY_VERSION BLAZECORE_TEST_XRAY_BIN
}

source_peer() (
  local repository=$1 commit=$2
  local directory="$cache/src-${repository##*/}-$commit"
  flock 9
  if [[ ! -d "$directory/.git" ]]; then
    git init --quiet "$directory"
  fi
  if [[ $(git -C "$directory" rev-parse --verify HEAD 2>/dev/null || true) != "$commit" ]]; then
    git -C "$directory" fetch --quiet --depth=1 "https://github.com/$repository.git" "$commit"
    git -C "$directory" checkout --quiet --detach FETCH_HEAD
  fi
  test "$(git -C "$directory" rev-parse HEAD)" = "$commit"
  printf '%s\n' "$directory"
) 9>"$cache/.source-lock"

build_peer() (
  local variant=$1 directory=$2 entry=$3
  shift 3
  local output="$directory/$variant-$GOTOOLCHAIN"
  flock 9
  if [[ ! -x "$output" ]]; then
    (cd "$directory" && GOMAXPROCS="$go_build_jobs" go build -mod=readonly -p "$go_build_jobs" -o "$output.tmp" "$@" "$entry")
    mv -- "$output.tmp" "$output"
  fi
  printf '%s\n' "$output"
) 9>"$cache/.build-lock"

xray_source() {
  source_peer XTLS/Xray-core a4a3dff5b20c2faae567b742c172c7b95e75c083
}

run_vless_vectors() {
  local xray
  xray=$(xray_source)
  checks vless-wire-vectors "$xray"
}

run_vless() {
  local xray mihomo sing_box
  xray=$(xray_source)
  mihomo=$(source_peer MetaCubeX/mihomo 94b13aed49b8dc41973e4bb3f721c5fa2c5c5c1f)
  sing_box=$(source_peer SagerNet/sing-box dfb80349bf5779ec0a3f834c9ec2794345bff8f0)

  XRAY_BINARY=$(build_peer vless-xray "$xray" ./main)
  MIHOMO_BINARY=$(build_peer vless-mihomo "$mihomo" . -ldflags '-X github.com/metacubex/mihomo/constant.Version=alpha-94b13aed')
  BLAZECORE_TEST_SING_BOX_BIN=$(build_peer vless-sing-box "$sing_box" ./cmd/sing-box -tags with_utls,with_quic)
  export XRAY_BINARY MIHOMO_BINARY BLAZECORE_TEST_SING_BOX_BIN
  checks vless-peer
  (
    use_xray_release
    XRAY_BINARY="$BLAZECORE_TEST_XRAY_BIN" checks reality-peer
  )
  checks vless-plain
  checks vless-stress
}

run_wireguard() {
  local xray sing_box
  xray=$(xray_source)
  sing_box=$(source_peer SagerNet/sing-box 7054cac5124465ffdb145870d7c01885566711b1)
  BLAZECORE_TEST_XRAY_BIN=$(build_peer wireguard-xray "$xray" ./main)
  BLAZECORE_TEST_SING_BOX_BIN=$(build_peer wireguard-sing-box "$sing_box" ./cmd/sing-box -tags with_gvisor,with_wireguard)
  export BLAZECORE_TEST_XRAY_BIN BLAZECORE_TEST_SING_BOX_BIN
  "$BLAZECORE_TEST_XRAY_BIN" version
  "$BLAZECORE_TEST_SING_BOX_BIN" version
  checks wireguard-peer
}

run_anytls() (
  local anytls_peer
  anytls_peer=$(mktemp)
  trap 'rm -f -- "$anytls_peer"' EXIT
  (cd tests/fixtures/anytls-peer && GOMAXPROCS="$go_build_jobs" go build -mod=readonly -p "$go_build_jobs" -o "$anytls_peer" .)
  ANYTLS_REFERENCE_PEER="$anytls_peer" checks protocols-anytls
)

run_optional_peers() (
  use_sing_box
  BLAZECORE_TEST_ANYTLS_SING_BOX_BIN=$(sing_box_release 1.15.0-alpha.13 bfc39f643a5ecc1b702c5723ff662e61dde813f12b3af0d0cfce4f629ff74047)
  BLAZECORE_TEST_MIHOMO_BIN=$(release_peer MetaCubeX/mihomo v1.19.31 mihomo-linux-amd64-compatible-v1.19.31.gz \
    04cf9f09671704f839ddbee2e93069dc831a4123a75281e725d1d96ab9ac1afc '')
  BLAZECORE_TEST_XRAY_BIN=$(release_peer XTLS/Xray-core v26.10.31 Xray-linux-64.zip \
    e4bd9119f50ae7c41658b1abd0679ae06f98bd864a2907ff33f2f2cf7081b214 xray)
  BLAZECORE_TEST_SSSERVER_BIN=$(release_peer shadowsocks/shadowsocks-rust v1.25.0 shadowsocks-v1.25.0.x86_64-unknown-linux-gnu.tar.xz \
    874f817fcf3e6d7681ec715a1c13c686c6eaae936524d102639b38364f3966ae ssserver)
  BLAZECORE_TEST_NAIVE_CADDY_BIN=$(release_peer klzgrad/forwardproxy v2.11.7-naive caddy-forwardproxy-naive.tar.xz \
    ac97057c925bb098eb575e7b0cb8bd547d4c5f845b09a3dedfbe34444aa7ae88 caddy-forwardproxy-naive/caddy)
  export BLAZECORE_TEST_ANYTLS_SING_BOX_BIN BLAZECORE_TEST_MIHOMO_BIN BLAZECORE_TEST_XRAY_BIN
  export BLAZECORE_TEST_SSSERVER_BIN BLAZECORE_TEST_NAIVE_CADDY_BIN

  local ws_peer
  ws_peer=$(sing_box_release 1.14.3 e2bdf179c15a3652955dc44867e33ca0965c9c9b91b34267dcc5a5d639a5feee)
  checks protocols-quic
  BLAZECORE_TEST_SING_BOX_BIN="$ws_peer" checks protocols-websocket
  checks optional-peer
)

run_local_peers() {
  use_sing_box
  checks protocols-mux
  checks local-protocols
}

export RUST_LOG=${RUST_LOG:-warn}
case "${1-}" in
# The CI jobs run each suite independently. A single local host can group
# the same parts by Cargo feature set without combining their features.
vless-peer)
  run_vless_vectors
  run_vless
  ;;
local-protocols)
  run_local_peers
  checks protocols-xudp
  ;;
optional-peer)
  run_anytls
  run_optional_peers
  ;;
vless-vectors) run_vless_vectors ;;
vless-transports) run_vless ;;
anytls-peer) run_anytls ;;
optional-transports) run_optional_peers ;;
local-peers) run_local_peers ;;
xudp-stress)
  use_sing_box
  checks protocols-xudp
  ;;
wireguard-peer) run_wireguard ;;
xhttp-peer)
  use_xray_release
  checks xhttp-peer
  ;;
external-dns | external-proxies | external-reality)
  use_sing_box
  checks "$1"
  ;;
kernel-wireguard) checks kernel-wireguard ;;
*)
  printf 'Unknown interoperability suite: %s\n' "${1-}" >&2
  exit 2
  ;;
esac
