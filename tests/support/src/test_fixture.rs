//! Shared test fixture infrastructure for integration tests
//!
//! This module provides a builder pattern for constructing integration tests
//! with minimal boilerplate. It supports VLESS, VMess, SOCKS, and other protocols.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::process::spawn_privileged_process;
pub use crate::process::{
    ProcessGuard, SingBoxCapability, find_singbox_binary, find_singbox_naive_binary,
    start_singbox_server, start_singbox_server_with, start_singbox_server_with_binary,
};

use super::certs::generate_test_cert_files as generate_test_cert;
use super::test_servers::{self, TlsVersion};

/// UUID used across all tests for consistency
pub const TEST_UUID: &str = "b85798ef-e9dc-46a4-9a87-8da4499d36d0";

pub fn vless_protocol() -> serde_json::Value {
    serde_json::json!({"type": "vless", "user_id": TEST_UUID, "udp_enabled": true})
}

mod launch;
pub use launch::*;
mod proxy;
pub use proxy::*;

type Rendered = crate::TestResult<Option<String>>;
type RenderStep<R> = fn(&mut R) -> Rendered;

mod build;
mod chain;
mod ciphers;
mod core_config;
mod endpoints;
mod local;
mod naive;
mod naive_config;
mod reality;
mod request;
mod singbox;
mod singbox_config;
mod streaming;
mod transports;
mod tun;
mod verified;
/// Builder for constructing test fixtures
pub struct ProxyTestFixture {
    proxies: Vec<ProxyConfig>,
    certs: Vec<(tempfile::TempPath, tempfile::TempPath)>,
    local_server: Option<LocalServerConfig>,
    ports: super::port_helper::PortHelper,
}

/// Hostname shared by the default NaiveProxy client and server fixtures.
pub const NAIVE_TEST_HOST: &str = "naive.test";

/// Configuration for local test HTTP/HTTPS server
pub struct LocalServerConfig {
    pub ip: String,
    pub port: u16,
    pub protocol: LocalServerProtocol,
}

#[derive(Clone, Copy)]
pub enum LocalServerProtocol {
    Http,
    HttpsTls12,
    HttpsTls13,
}

/// Built test fixture ready for testing
pub struct BuiltFixture {
    _tun_route: Option<RouteGuard>,
    _guards: Vec<ProcessGuard>,
    _local_servers: Vec<test_servers::TestServer>,
    _config_files: Vec<tempfile::NamedTempFile>,
    _certs: Vec<(tempfile::TempPath, tempfile::TempPath)>,
    /// Handles for TUN background tasks (keep alive for duration of test)
    _tun_handles: Vec<tokio::task::JoinHandle<()>>,
    entry_ip: String,
    entry_port: u16,
    local_server_ip: Option<String>,
    local_server_port: Option<u16>,
    local_server_protocol: Option<LocalServerProtocol>,
    /// TUN interface name (if TUN entry is used)
    tun_interface: Option<String>,
    /// Virtual server IP within TUN subnet (if TUN entry is used)
    tun_virtual_server_ip: Option<String>,
}

impl ProxyTestFixture {
    /// Create a new test fixture builder
    pub fn new() -> Self {
        Self {
            proxies: Vec::new(),
            certs: Vec::new(),
            local_server: None,
            ports: super::port_helper::PortHelper::new(),
        }
    }

    fn push_proxy(&mut self, ip: String, port: u16, proxy_type: ProxyType) {
        let role = if self.proxies.is_empty() {
            ProxyRole::Entry
        } else {
            ProxyRole::Intermediate
        };
        self.proxies.push(ProxyConfig {
            ip,
            port,
            proxy_type,
            role,
        });
    }
}
#[cfg(test)]
mod tests;

impl Default for ProxyTestFixture {
    fn default() -> Self {
        Self::new()
    }
}
