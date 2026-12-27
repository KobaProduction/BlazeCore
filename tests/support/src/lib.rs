//! Test helper modules

pub mod certs;
pub mod config;
pub mod curl;
pub mod isolated;
#[cfg(target_os = "linux")]
pub mod linux_tun;
pub mod measure;
pub mod port_helper;
pub mod process;
pub mod quic;
pub mod socks5;
pub mod test_fixture;
pub mod test_servers;
pub mod vless;
pub mod wireguard;
pub mod xray;

/// Failure types shared by network fixtures and their test cases.
pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Test failures that can cross task boundaries.
pub type SendTestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
