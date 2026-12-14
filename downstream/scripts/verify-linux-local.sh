#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
cache=${XDG_CACHE_HOME:-$HOME/.cache}/blazecore-pre-push
mkdir -p -- "$cache"
cd -- "$(dirname -- "$0")/../.."

failed=()
run_check() {
  local name=$1
  shift
  printf '\n==> %s\n' "$name"
  if ! "$@"; then
    failed+=("$name")
  fi
}

prepare_snapshot() {
  local bundle=$1 revision=$2
  checkout=$(mktemp -d "$cache/checkout.XXXXXX")
  trap 'rm -rf -- "$checkout"' EXIT
  git -C "$checkout" init --quiet
  git -C "$checkout" fetch --quiet --no-tags "$bundle" "$3"
  git -C "$checkout" checkout --quiet --detach "$revision"
  test "$(git -C "$checkout" rev-parse HEAD)" = "$revision"
  cd "$checkout"
  export CARGO_TARGET_DIR="${BLAZECORE_LINUX_TARGET_DIR:-${CARGO_TARGET_DIR:-$cache/target}}"
}

run_wsl_privileged_test() {
  local target=$1 features=$2
  shift 2
  local artifact=$target
  local -a selector=(--test "$target")
  local -a feature_args=()
  if [[ "$target" == lib ]]; then
    artifact=blazecore
    selector=(--lib)
  fi
  if [[ -n "$features" ]]; then feature_args=(--features "$features"); fi
  local executable
  executable=$(
    cargo test -p blazecore --locked "${feature_args[@]}" "${selector[@]}" --no-run --message-format json |
      jq -r --arg artifact "$artifact" 'select(.reason == "compiler-artifact" and .target.name == $artifact and .profile.test and .executable != null) | .executable'
  ) || return
  if [[ ! -x "$executable" ]]; then
    printf 'Could not identify the compiled %s test\n' "$target" >&2
    return 1
  fi
  bash .github/require-tests.sh wsl.exe --distribution "$WSL_DISTRO_NAME" --user root --cd "$PWD" --exec \
    env "BLAZECORE_RESOLVED_ROOT=${BLAZECORE_RESOLVED_ROOT:-/usr}" "$executable" "$@"
}

run_kernel_checks() {
  local -a elevated=(sudo -n)
  local use_wsl_root=false
  if ! sudo -n true 2>/dev/null; then
    if [[ -n "${WSL_DISTRO_NAME-}" ]] && command -v wsl.exe >/dev/null; then
      elevated=(wsl.exe --distribution "$WSL_DISTRO_NAME" --user root --cd "$PWD" --exec)
      use_wsl_root=true
    fi
    if ! "${elevated[@]}" true 2>/dev/null; then
      printf '\nKernel TUN and WireGuard require a privileged Linux runner. GitHub Actions runs those checks.\n'
      return
    fi
  fi

  if command -v wg >/dev/null && "${elevated[@]}" unshare --net ip link add test-wg type wireguard 2>/dev/null; then
    if "$use_wsl_root"; then
      run_check 'Linux kernel WireGuard' run_wsl_privileged_test privileged privileged-tests wireguard_kernel:: --test-threads=1
    else
      run_check 'Linux kernel WireGuard' bash downstream/scripts/test-linux-interop.sh kernel-wireguard
    fi
  else
    printf '\nKernel WireGuard is unavailable on this Linux host. GitHub Actions runs that check.\n'
  fi

  if [[ -c /dev/net/tun ]] && "${elevated[@]}" unshare --net nft --check -f - 2>/dev/null <<'NFT'; then
table inet blaze_verify {
    chain pre {
        type filter hook prerouting priority filter;
        fib daddr type local ct state established accept
    }
}
NFT
    if "$use_wsl_root"; then
      run_check 'Linux kernel TUN' run_wsl_privileged_test privileged privileged-tests tun_kernel:: --test-threads=1
      run_check 'Linux managed TUN' run_wsl_privileged_test lib '' desktop::linux::tests::managed_kernel_capture_and_cleanup --ignored --nocapture --test-threads=1
      run_check 'Linux side-effect-free check' run_wsl_privileged_test process_contract '' config_tooling::check_dry_run_does_not_dispatch_cleanup --ignored --nocapture
    else
      run_check 'Linux kernel TUN' bash downstream/scripts/test-linux.sh kernel-tun
      export BLAZECORE_RESOLVED_ROOT=${BLAZECORE_RESOLVED_ROOT:-/usr}
      run_check 'Linux managed TUN' bash downstream/scripts/test-linux.sh managed-tun
    fi
  else
    printf '\nKernel TUN requires inet FIB and conntrack in nftables. GitHub Actions runs that check.\n'
  fi
}

if [[ $# == 3 ]]; then
  prepare_snapshot "$1" "$2" "$3"
  run_check 'Linux x64 verification' pwsh -NoLogo -NoProfile -File downstream/scripts/verify.ps1
  run_check 'Linux x64 native artifacts' pwsh -NoLogo -NoProfile -File downstream/scripts/build.ps1 -Target x86_64-unknown-linux-gnu
  run_check 'Linux x64 release package' pwsh -NoLogo -NoProfile -File downstream/scripts/build-release-package.ps1 -Target x86_64-unknown-linux-gnu
elif [[ $# != 0 && ${1-} != kernel ]]; then
  printf 'Usage: %s [git-bundle commit ref | kernel]\n' "$0" >&2
  exit 2
fi

if [[ ${1-} != kernel ]]; then
  run_check 'Linux rootless protocol contracts' bash downstream/scripts/test-linux.sh rootless
  for suite in local-protocols optional-peer xhttp-peer external-dns external-proxies external-reality wireguard-peer vless-peer; do
    run_check "$suite" bash downstream/scripts/test-linux-interop.sh "$suite"
  done
fi
run_kernel_checks

if ((${#failed[@]} > 0)); then
  printf '\nFailed Linux checks:\n' >&2
  printf '  %s\n' "${failed[@]}" >&2
  exit 1
fi
printf '\nLocal Linux checks passed.\n'
