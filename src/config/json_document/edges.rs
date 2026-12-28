//! Resolve listener and internal destinations after lowering all documents and presets.
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

use super::{Config, child};
use crate::config::{BindLocation, ServerConfig, ServerProxyConfig as Protocol, Transport};
use crate::http_router::Target;

#[cfg(test)]
mod tests;

pub(super) fn resolve(configs: &mut [Config]) -> Result<(), String> {
    if !configs.iter().any(needs_binding) {
        return Ok(());
    }
    let mut graph = Graph::new(configs);
    for (index, config) in configs.iter_mut().enumerate() {
        let Config::Server(server) = config else {
            continue;
        };
        let source = Source {
            index,
            name: server.name.as_deref(),
        };
        graph.bind(source, &mut server.protocol).map_err(|error| {
            let path = child("/inbounds", server.name.as_deref().unwrap_or_default());
            format!("{error} at {path}/protocol")
        })?;
    }
    graph.check_internal(configs)?;
    graph.check_addresses(configs)?;
    graph.check_cycles()
}

fn needs_binding(config: &Config) -> bool {
    let Config::Server(server) = config else {
        return false;
    };
    matches!(server.bind_location, BindLocation::Internal { .. })
        || routes_traffic(&server.protocol)
}

fn routes_traffic(protocol: &Protocol) -> bool {
    match protocol {
        Protocol::HttpRouter(_) => true,
        Protocol::Tls {
            passthrough_targets,
            tls_targets,
            default_tls_target,
            ..
        } => {
            !passthrough_targets.is_empty()
                || tls_targets
                    .values()
                    .chain(default_tls_target.as_deref())
                    .any(|t| matches!(t.protocol, Protocol::HttpRouter(_)))
        }
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Tls,
    Http,
}

#[derive(Clone, Copy)]
struct Source<'a> {
    index: usize,
    name: Option<&'a str>,
}

struct Endpoint {
    index: usize,
    kind: Kind,
    destination: Destination,
}

enum Destination {
    Socket {
        address: SocketAddr,
        proxy: Option<bool>,
    },
    Internal {
        owner: String,
    },
}

impl Endpoint {
    fn new(index: usize, server: &ServerConfig) -> Option<Self> {
        let kind = match server.protocol {
            Protocol::Tls { .. } => Kind::Tls,
            Protocol::HttpRouter(_) | Protocol::Xhttp(_) => Kind::Http,
            _ => return None,
        };
        let destination = Destination::new(server)?;
        Some(Self {
            index,
            kind,
            destination,
        })
    }
}

impl Destination {
    fn new(server: &ServerConfig) -> Option<Self> {
        let destination = match &server.bind_location {
            BindLocation::Internal { owner } => Destination::Internal {
                owner: owner.clone(),
            },
            _ => {
                let address = loopback(server)?;
                Destination::Socket {
                    address,
                    proxy: proxy_trust(server, address),
                }
            }
        };
        Some(destination)
    }
}

impl Endpoint {
    fn bind(
        &self,
        source: Source<'_>,
        target: &mut Target,
        kind: Kind,
    ) -> Result<(), &'static str> {
        if self.kind != kind {
            return Err("incompatible_router_target");
        }
        match &self.destination {
            Destination::Internal { owner } => {
                if source.name != Some(owner.as_str()) {
                    return Err("foreign_internal_inbound");
                }
                if target.send_proxy_protocol.is_some() {
                    return Err("internal_proxy_protocol");
                }
                target.mark_internal();
            }
            Destination::Socket { address, proxy } => {
                Self::bind_socket(target, *address, *proxy)?;
            }
        }
        Ok(())
    }

    fn bind_socket(
        target: &mut Target,
        address: SocketAddr,
        proxy: Option<bool>,
    ) -> Result<(), &'static str> {
        if proxy.is_some() != target.send_proxy_protocol.is_some() {
            return Err("proxy_protocol_mismatch");
        }
        if proxy == Some(false) {
            return Err("untrusted_router_peer");
        }
        target.mark_socket(address);
        Ok(())
    }
}

fn proxy_trust(server: &ServerConfig, address: SocketAddr) -> Option<bool> {
    let peer = match address {
        SocketAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        SocketAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
    };
    Some(
        server
            .tcp_settings
            .as_ref()?
            .proxy_protocol
            .as_ref()?
            .trusts(peer),
    )
}

fn loopback(server: &ServerConfig) -> Option<SocketAddr> {
    let BindLocation::Address(ranges) = &server.bind_location else {
        return None;
    };
    let mut ranges = ranges.iter();
    let range = ranges.next()?;
    if server.transport != Transport::Tcp || ranges.next().is_some() {
        return None;
    }
    let &[port] = range.ports() else { return None };
    let address = range.address().socket_addr(port)?;
    (port != 0 && address.ip().is_loopback()).then_some(address)
}

struct Graph {
    endpoints: HashMap<String, Endpoint>,
    used: HashMap<SocketAddr, usize>,
    edges: Vec<Vec<usize>>,
    incoming: Vec<usize>,
}

impl Graph {
    fn new(configs: &[Config]) -> Self {
        let mut endpoints = HashMap::new();
        for (index, config) in configs.iter().enumerate() {
            if let Config::Server(server) = config
                && let Some(name) = &server.name
                && let Some(endpoint) = Endpoint::new(index, server)
            {
                endpoints.insert(name.clone(), endpoint);
            }
        }
        Self {
            endpoints,
            used: HashMap::new(),
            edges: vec![Vec::new(); configs.len()],
            incoming: vec![0; configs.len()],
        }
    }

    fn bind(&mut self, from: Source<'_>, protocol: &mut Protocol) -> Result<(), &'static str> {
        let Protocol::Tls {
            tls_targets,
            default_tls_target,
            passthrough_targets,
            ..
        } = protocol
        else {
            return self.http(from, protocol);
        };
        for target in passthrough_targets.values_mut() {
            self.link(from, target, Kind::Tls)?;
        }
        for tls in tls_targets
            .values_mut()
            .chain(default_tls_target.as_deref_mut())
        {
            self.http(from, &mut tls.protocol)?;
        }
        Ok(())
    }

    fn http(&mut self, from: Source<'_>, protocol: &mut Protocol) -> Result<(), &'static str> {
        if let Protocol::HttpRouter(router) = protocol {
            for target in router.targets_mut() {
                self.link(from, target, Kind::Http)?;
            }
        }
        Ok(())
    }

    fn link(
        &mut self,
        from: Source<'_>,
        target: &mut Target,
        kind: Kind,
    ) -> Result<(), &'static str> {
        let endpoint = self
            .endpoints
            .get(&target.inbound)
            .ok_or("expected_fixed_loopback_router_target")?;
        endpoint.bind(from, target, kind)?;
        if let Some(address) = target.address {
            self.used.insert(address, endpoint.index);
        }
        self.edges[from.index].push(endpoint.index);
        self.incoming[endpoint.index] += 1;
        Ok(())
    }

    fn check_internal(&self, configs: &[Config]) -> Result<(), String> {
        for (index, config) in configs.iter().enumerate() {
            let Config::Server(server) = config else {
                continue;
            };
            let BindLocation::Internal { owner } = &server.bind_location else {
                continue;
            };
            let prefix = child(&child("/inbounds", owner), "internal_inbounds");
            let path = child(&prefix, server.name.as_deref().unwrap_or_default());
            if self.incoming[index] == 0 {
                return Err(format!("unused_internal_inbound at {path}"));
            }
            if !self.edges[index].is_empty() {
                return Err(format!("nested_internal_forward at {path}"));
            }
        }
        Ok(())
    }

    fn check_addresses(&self, configs: &[Config]) -> Result<(), String> {
        if self.used.is_empty() {
            return Ok(());
        }
        let ports = self
            .used
            .keys()
            .map(SocketAddr::port)
            .collect::<HashSet<_>>();
        for (index, config) in configs.iter().enumerate() {
            let Config::Server(server) = config else {
                continue;
            };
            if server.transport == Transport::Tcp
                && self.overlaps(index, &server.bind_location, &ports)
            {
                return Err("ambiguous_router_target at /inbounds".into());
            }
        }
        Ok(())
    }

    fn overlaps(&self, index: usize, bind: &BindLocation, ports: &HashSet<u16>) -> bool {
        let BindLocation::Address(ranges) = bind else {
            return false;
        };
        ranges.iter().any(|range| {
            range.ports().iter().any(|&port| {
                ports.contains(&port) && self.conflicts(index, range.address().socket_addr(port))
            })
        })
    }

    fn conflicts(&self, index: usize, address: Option<SocketAddr>) -> bool {
        // A DNS name or wildcard on a forwarded port can claim the same loopback socket.
        let Some(address) = address else { return true };
        let ip = address.ip().to_canonical();
        let socket = SocketAddr::new(ip, address.port());
        ip.is_unspecified() || self.used.get(&socket).is_some_and(|&owner| owner != index)
    }

    fn check_cycles(mut self) -> Result<(), String> {
        let mut ready: Vec<_> = self
            .incoming
            .iter()
            .enumerate()
            .filter_map(|(i, &n)| (n == 0).then_some(i))
            .collect();
        while let Some(from) = ready.pop() {
            for &to in &self.edges[from] {
                self.incoming[to] -= 1;
                if self.incoming[to] == 0 {
                    ready.push(to);
                }
            }
        }
        if self.incoming.iter().any(|&n| n != 0) {
            return Err("router_cycle at /inbounds".into());
        }
        Ok(())
    }
}
