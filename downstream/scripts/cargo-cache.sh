#!/usr/bin/env bash
# Sourced by the Linux build/test entry points. Run with --print or --guard
# from PowerShell to use the same path and disk checks.
blazecore_cache_toolchain() {
    local repo version host
    repo=${1:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)} || return
    version=$(sed -nE 's/^channel[[:space:]]*=[[:space:]]*"([0-9.]+)"[[:space:]]*$/\1/p' "$repo/rust-toolchain.toml") || return
    [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo 'Expected a pinned Rust version.' >&2; return 1; }
    host=$(rustc "+$version" -vV | sed -n 's/^host: //p')
    [[ "$host" =~ ^[a-zA-Z0-9_-]+$ ]] || { echo 'Could not resolve the pinned Rust host.' >&2; return 1; }
    printf '%s-%s\n' "$version" "$host"
}

blazecore_cache_path() {
    local flavor='' root repo toolchain
    if [[ -n ${CARGO_TARGET_DIR:-} ]]; then
        root=$CARGO_TARGET_DIR
    elif [[ -n ${BLAZECORE_TARGET_DIR:-} ]]; then
        root=$BLAZECORE_TARGET_DIR
    elif [[ ${GITHUB_ACTIONS:-} == true ]]; then
        repo=${2:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)} || return
        root="$repo/target"
    else
        toolchain=$(blazecore_cache_toolchain "${2-}") || return
        root="${KOBA_RUST_TARGET_ROOT:-${XDG_CACHE_HOME:-$HOME/.cache}/kobaproduction/rust-target/v1}"
        [[ ${1:-workspace} != pre-push ]] || flavor=/pre-push
        root="$root/blazecore/$toolchain$flavor"
    fi
    [[ "$root" = /* ]] || { echo 'Cargo cache overrides must be absolute paths.' >&2; return 1; }
    printf '%s\n' "$root"
}

blazecore_guard_cache() {
    local path=$1 directory filesystem blocks
    [[ "$path" = /* ]] || { echo 'Cargo cache path must be absolute.' >&2; return 1; }
    directory=$path
    while [[ ! -e "$directory" ]]; do directory=$(dirname -- "$directory"); done
    [[ -d "$directory" ]] || { echo "Not a cache directory: $directory" >&2; return 1; }
    directory=$(cd -- "$directory" && pwd -P) || return
    if [[ -n ${WSL_DISTRO_NAME:-} ]]; then
        filesystem=$(stat -f -c %T -- "$directory") || return
        case "$filesystem" in
            9p|v9fs|drvfs|smb2|cifs|fuseblk)
                echo "Use a native Linux filesystem for the WSL Cargo cache: $path" >&2
                return 1
                ;;
        esac
    fi
    blocks=$(df -Pk "$directory" | awk 'NR == 2 { print $4 }') || return
    if [[ ! "$blocks" =~ ^[0-9]+$ ]] || (( blocks < 8 * 1024 * 1024 )); then
        echo "BlazeCore needs at least 8 GiB of free space on the Cargo cache filesystem: $path" >&2
        return 1
    fi
}

blazecore_use_cargo_cache() {
    local path
    path=$(blazecore_cache_path "${1:-workspace}" "${2-}") || return
    blazecore_guard_cache "$path" || return
    export CARGO_TARGET_DIR=$path
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    set -euo pipefail
    case "${1-}" in
        --print) blazecore_cache_path "${2:-workspace}" ;;
        --guard) blazecore_guard_cache "${2:?Pass an absolute Cargo cache directory}" ;;
        *) echo "Usage: $0 --print [workspace|pre-push] | --guard PATH" >&2; exit 2 ;;
    esac
fi
