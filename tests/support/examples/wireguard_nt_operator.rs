//! Keeps a temporary WireGuardNT 1.1 fixture adapter alive while stdin is open.
//! The caller provisions and verifies the isolated test addresses and routes.
//! Supply an endpoint and comma-separated AllowedIPs for each peer. The key
//! file lists the local private key, then each peer public key in argument order.

#[cfg(not(windows))]
fn main() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "WireGuardNT operator fixture requires Windows",
    ))
}

#[cfg(windows)]
fn main() -> std::io::Result<()> {
    windows::run()
}

#[cfg(windows)]
#[path = "wireguard_nt_operator/windows.rs"]
mod windows;
