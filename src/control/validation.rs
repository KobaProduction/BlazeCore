use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;

use super::store::{absolute_path, lock_path};
use crate::config::{BindLocation, ResolvedConfig, Transport, ValidatedConfigs};
use crate::socket_util::EgressSockets;

use std::path::{Path, PathBuf};
#[derive(Default)]
struct Reservations {
    paths: HashSet<PathBuf>,
    addresses: Vec<SocketAddr>,
    #[cfg(windows)]
    pipes: HashSet<String>,
    socket_count: usize,
}
pub fn validate_resources(validated: &ValidatedConfigs, egress: &EgressSockets) -> io::Result<()> {
    let mut reserved = Reservations::default();
    reserved.reserve_state(validated)?;
    for listener in &validated.control.listeners {
        reserved.reserve_bind(&listener.bind, egress)?;
    }
    reserved.check_limit()?;
    for config in &validated.configs {
        if let ResolvedConfig::Server(server) = config {
            reserved.check_proxy(
                &server.bind_location,
                server.transport == Transport::Tcp,
                egress,
            )?;
        }
    }
    Ok(())
}

impl Reservations {
    fn reserve_state(&mut self, validated: &ValidatedConfigs) -> io::Result<()> {
        for group in &validated.dns_groups {
            if let Some(path) = group
                .fake_ip
                .as_ref()
                .and_then(|options| options.state_file.as_ref())
            {
                let path = absolute_path(path)?;
                self.paths.insert(lock_path(&path));
                self.paths.insert(path);
            }
        }
        if let Some(path) = &validated.control.cache_file_path {
            self.reserve_path(path)?;
        }
        Ok(())
    }
    fn reserve_path(&mut self, path: &Path) -> io::Result<()> {
        let path = absolute_path(path)?;
        if !self.paths.insert(path.clone()) || !self.paths.insert(lock_path(&path)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "controller/cache/fake-IP paths or ownership locks overlap",
            ));
        }
        Ok(())
    }
    fn reserve_bind(&mut self, bind: &BindLocation, egress: &EgressSockets) -> io::Result<()> {
        match bind {
            BindLocation::Path(path) => self.reserve_listener_path(path),
            BindLocation::Address(ranges) => {
                for range in ranges.iter() {
                    for address in range.to_socket_addrs_for(egress)? {
                        self.reserve_address(address)?;
                    }
                }
                Ok(())
            }
            BindLocation::Unspecified {} | BindLocation::Internal { .. } => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Clash API has no listener address",
            )),
        }
    }
    fn reserve_listener_path(&mut self, path: &Path) -> io::Result<()> {
        #[cfg(windows)]
        if !self
            .pipes
            .insert(path.to_string_lossy().to_ascii_lowercase())
        {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "duplicate management pipe",
            ));
        }
        #[cfg(not(windows))]
        self.reserve_path(path)?;
        self.socket_count += 1;
        Ok(())
    }
    fn reserve_address(&mut self, address: SocketAddr) -> io::Result<()> {
        if self.addresses.iter().any(|other| overlaps(*other, address)) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "Clash API listener addresses overlap",
            ));
        }
        self.addresses.push(address);
        self.socket_count += 1;
        self.check_limit()
    }
    fn check_limit(&self) -> io::Result<()> {
        if self.socket_count > 16 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Clash API exceeds 16 bound sockets",
            ));
        }
        Ok(())
    }
    fn check_proxy(
        &self,
        bind: &BindLocation,
        tcp: bool,
        egress: &EgressSockets,
    ) -> io::Result<()> {
        match bind {
            BindLocation::Path(path) if !self.paths.is_empty() => self.check_path(path),
            BindLocation::Address(ranges) if tcp && !self.addresses.is_empty() => {
                for range in ranges.iter() {
                    self.check_addresses(&range.to_socket_addrs_for(egress)?)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    fn check_addresses(&self, proxy: &[SocketAddr]) -> io::Result<()> {
        if proxy.iter().any(|address| {
            self.addresses
                .iter()
                .any(|other| overlaps(*address, *other))
        }) {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "proxy listener overlaps Clash API listener",
            ));
        }
        Ok(())
    }
    fn check_path(&self, path: &Path) -> io::Result<()> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        let parent = match parent.canonicalize() {
            Ok(parent) => parent,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        if path
            .file_name()
            .is_some_and(|name| self.paths.contains(&parent.join(name)))
        {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "proxy socket overlaps controller or state path",
            ));
        }
        Ok(())
    }
}

fn overlaps(a: SocketAddr, b: SocketAddr) -> bool {
    if a.port() == 0 || a.port() != b.port() {
        return false;
    }
    let a = a.ip().to_canonical();
    let b = b.ip().to_canonical();
    match (a, b) {
        (std::net::IpAddr::V4(a), std::net::IpAddr::V4(b)) => {
            a == b || a.is_unspecified() || b.is_unspecified()
        }
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => {
            a == b || a.is_unspecified() || b.is_unspecified()
        }
        // IPv6 wildcard listeners may also accept IPv4 connections.
        (std::net::IpAddr::V6(v6), _) | (_, std::net::IpAddr::V6(v6)) => v6.is_unspecified(),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn listener_overlap_respects_address_families_and_dual_stack_wildcards() {
        for (a, b, expected) in [
            ("0.0.0.0:9090", "[::1]:9090", false),
            ("0.0.0.0:9090", "127.0.0.1:9090", true),
            ("[::]:9090", "127.0.0.1:9090", true),
            ("[::]:9090", "0.0.0.0:9090", true),
            ("[::]:9090", "[::1]:9090", true),
            ("127.0.0.1:9090", "[::ffff:127.0.0.1]:9090", true),
            ("0.0.0.0:9090", "[::ffff:127.0.0.1]:9090", true),
            ("127.0.0.1:9090", "[::1]:9090", false),
            ("0.0.0.0:9090", "127.0.0.1:9091", false),
            ("0.0.0.0:0", "0.0.0.0:0", false),
        ] {
            let a = a.parse().unwrap();
            let b = b.parse().unwrap();
            assert_eq!(overlaps(a, b), expected, "{a}, {b}");
            assert_eq!(overlaps(b, a), expected, "{b}, {a}");
        }
    }

    #[test]
    fn ipv4_controller_wildcard_allows_ipv6_loopback_listeners() {
        use serde_json::json;
        for second in [
            json!({"clash_api_address":"[::1]:9090", "secret":"test"}),
            json!({"address":"[::1]:9090", "protocol":{"type":"socks"}, "rules":"allow-all-direct"}),
        ] {
            let configs = serde_json::from_str(
                &json!([
                    {"clash_api_address":"0.0.0.0:9090", "secret":"test"}, second
                ])
                .to_string(),
            )
            .unwrap();
            let validated = crate::config::create_server_configs(configs).unwrap();
            validate_resources(&validated, &EgressSockets::Standalone).unwrap();
        }
    }

    #[test]
    fn cache_only_configuration_reserves_state_and_lock_paths() {
        let directory = tempfile::tempdir().unwrap();
        let cache = directory.path().join("cache.db");
        for socket in [cache.clone(), lock_path(&cache)] {
            let configs = serde_json::from_str(
                &serde_json::json!([
                    {"cache_file_path":cache},
                    {"path":socket,"protocol":{"type":"socks"},"rules":"allow-all-direct"}
                ])
                .to_string(),
            )
            .unwrap();
            let validated = crate::config::create_server_configs(configs).unwrap();
            let error = validate_resources(&validated, &EgressSockets::Standalone).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
            assert_eq!(
                error.to_string(),
                "proxy socket overlaps controller or state path"
            );
        }
    }

    #[test]
    fn state_reservations_do_not_restrict_unrelated_proxy_socket_paths() {
        let directory = tempfile::tempdir().unwrap();
        for socket in [
            directory.path().join("proxy.lock"),
            directory.path().join("missing/proxy.sock"),
        ] {
            let configs = serde_json::from_str(
                &serde_json::json!([
                    {"cache_file_path":directory.path().join("cache.db")},
                    {"path":socket,"protocol":{"type":"socks"},"rules":"allow-all-direct"}
                ])
                .to_string(),
            )
            .unwrap();
            let validated = crate::config::create_server_configs(configs).unwrap();
            validate_resources(&validated, &EgressSockets::Standalone).unwrap();
        }
    }
}
