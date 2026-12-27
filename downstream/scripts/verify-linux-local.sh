#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
cache=${XDG_CACHE_HOME:-$HOME/.cache}/blazecore-pre-push
mkdir -p -- "$cache"
cd -- "$(dirname -- "$0")/../.."
source downstream/scripts/cargo-cache.sh

failed=()
run_check() {
  local name=$1 start=$SECONDS result=passed
  shift
  printf '\n==> %s\n' "$name"
  if ! "$@"; then
    result=failed
    failed+=("$name")
  fi
  printf 'Linux | %s | %s | %ds\n' "$name" "$result" "$((SECONDS - start))"
}

prepare_snapshot() {
  local source=$1 revision=$2
  exec 8>"$cache/verify.lock"
  flock -n 8 || {
    printf 'Another Linux pre-push check is running.\n' >&2
    exit 1
  }
  pwsh -NoLogo -NoProfile -File downstream/scripts/prepare-push-checkout.ps1 \
    -Cache "$cache" -Source "$source" -Revision "$revision" -Ref "$3"
  cd "$cache/checkout"
  # Legacy override remains supported for this Linux-only hook.
  if [[ -n ${BLAZECORE_LINUX_TARGET_DIR:-} ]]; then export CARGO_TARGET_DIR=$BLAZECORE_LINUX_TARGET_DIR; fi
  blazecore_use_cargo_cache pre-push "$PWD"
}

run_elevated_test() {
  local -n launcher=$1
  local target=$2 features=$3
  shift 3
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
  local -a test_command=("$executable" "$@")
  if [[ "$target" == privileged && ${1-} == tun_kernel:: ]]; then
    # TUN routes and the fixture's sysfs device checks must use the same private namespace.
    test_command=(unshare --net --mount --propagation private -- sh -ec '
      mount -t sysfs -o ro,nosuid,nodev,noexec sysfs /sys
      ip link set dev lo up
      exec "$@"
    ' sh "${test_command[@]}")
  fi
  bash .github/require-tests.sh "${launcher[@]}" \
    env "BLAZECORE_RESOLVED_ROOT=${BLAZECORE_RESOLVED_ROOT:-/usr}" "${test_command[@]}"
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
      run_check 'Linux kernel WireGuard' run_elevated_test elevated privileged privileged-tests wireguard_kernel:: --test-threads=1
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
    run_check 'Linux kernel TUN' run_elevated_test elevated privileged privileged-tests tun_kernel:: --test-threads=1
    if "$use_wsl_root"; then
      run_check 'Linux managed TUN' run_elevated_test elevated lib '' desktop::linux::tests::managed_kernel_capture_and_cleanup --ignored --nocapture --test-threads=1
      run_check 'Linux side-effect-free check' run_elevated_test elevated process_contract '' config_tooling::check_dry_run_does_not_dispatch_cleanup --ignored --nocapture
    else
      export BLAZECORE_RESOLVED_ROOT=${BLAZECORE_RESOLVED_ROOT:-/usr}
      run_check 'Linux managed TUN' bash downstream/scripts/test-linux.sh managed-tun
    fi
  else
    printf '\nKernel TUN requires inet FIB and conntrack in nftables. GitHub Actions runs that check.\n'
  fi
}

export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-4}

if [[ $# == 3 ]]; then
  prepare_snapshot "$1" "$2" "$3"
  run_check 'Linux x64 verification' pwsh -NoLogo -NoProfile -File downstream/scripts/verify.ps1
  run_check 'Linux x64 native artifacts' pwsh -NoLogo -NoProfile -File downstream/scripts/build.ps1 -Target x86_64-unknown-linux-gnu
elif [[ $# != 0 && ${1-} != kernel ]]; then
  printf 'Usage: %s [git-source commit ref | kernel]\n' "$0" >&2
  exit 2
fi

if [[ $# != 3 ]]; then blazecore_use_cargo_cache; fi

if [[ -z ${CARGO_BUILD_TARGET:-} ]]; then
  # Match verify.ps1 and build.ps1, including kernel-only checks.
  toolchain=$(blazecore_cache_toolchain "$PWD")
  export CARGO_BUILD_TARGET=${toolchain#*-}
fi

if [[ ${1-} != kernel ]]; then
  run_check 'Release packaging and promotion' python3 scripts/test-release.py
  run_check 'Linux rootless protocol contracts' bash downstream/scripts/test-linux.sh rootless
  # Finish default-feature library tests before switching to optional-peer-tests.
  run_check anytls-peer bash downstream/scripts/test-linux-interop.sh anytls-peer
  run_check vless-vectors bash downstream/scripts/test-linux-interop.sh vless-vectors
  run_check 'Compile peer tests' bash downstream/scripts/test-linux.sh build-peer-tests
  for suite in local-peers optional-transports xhttp-peer wireguard-peer vless-transports xudp-stress external-dns external-proxies external-reality; do
    run_check "$suite" bash downstream/scripts/test-linux-interop.sh "$suite"
  done
fi
run_kernel_checks

if [[ $# == 3 ]]; then
  run_check 'Linux x64 release package' pwsh -NoLogo -NoProfile -File downstream/scripts/build-release-package.ps1 -Target x86_64-unknown-linux-gnu
fi

if ((${#failed[@]} > 0)); then
  printf '\nFailed Linux checks:\n' >&2
  printf '  %s\n' "${failed[@]}" >&2
  exit 1
fi
printf '\nLocal Linux checks passed.\n'
