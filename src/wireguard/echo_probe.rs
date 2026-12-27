//! Session-local control for an Echo Request sent by an active WireGuard connector.

use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tokio_util::task::AbortOnDropHandle;

use super::Connector;
use crate::config::{
    ResolvedClientHop, ResolvedClientProxyConfig, ResolvedConfig, ValidatedConfigs, tun::IcmpProbe,
};

pub(in crate::wireguard) struct PreparedEchoProbe {
    config: IcmpProbe,
    connector: Arc<Connector>,
}

pub(super) fn prepare(
    validated: &ValidatedConfigs,
    connectors: &HashMap<String, Arc<Connector>>,
) -> io::Result<Vec<PreparedEchoProbe>> {
    validated
        .configs
        .iter()
        .filter_map(|config| match config {
            ResolvedConfig::TunServer(tun) => tun.icmp_probe.as_ref(),
            _ => None,
        })
        .map(|config| prepare_probe(config, validated, connectors))
        .collect()
}

fn prepare_probe(
    config: &IcmpProbe,
    validated: &ValidatedConfigs,
    connectors: &HashMap<String, Arc<Connector>>,
) -> io::Result<PreparedEchoProbe> {
    let catalog = validated
        .catalog
        .as_ref()
        .ok_or_else(|| io::Error::other("missing TUN probe outbound catalog"))?;
    let route = catalog.route(&config.outbound)?;
    let id = probe_endpoint(&route)?;
    let connector = connectors.get(id).cloned().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "ICMP probe needs a userspace WireGuard outbound",
        )
    })?;
    Ok(PreparedEchoProbe {
        config: config.clone(),
        connector,
    })
}
fn probe_endpoint(route: &crate::config::ResolvedClientChain) -> io::Result<&str> {
    let mut hops = route.hops.iter();
    let (Some(ResolvedClientHop::Single(client)), None) = (hops.next(), hops.next()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ICMP probe needs a single WireGuard outbound",
        ));
    };
    let ResolvedClientProxyConfig::Wireguard(reference) = &client.protocol else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ICMP probe needs a WireGuard outbound",
        ));
    };
    Ok(&reference.endpoint_id)
}
type Target = Arc<parking_lot::RwLock<Arc<Connector>>>;

pub(in crate::wireguard) struct ProbeRuntime {
    config: IcmpProbe,
    target: Target,
    _task: AbortOnDropHandle<()>,
}

impl PreparedEchoProbe {
    pub(super) fn compatible(&self, running: &ProbeRuntime) -> bool {
        self.config == running.config
    }

    pub(super) fn publish(&self, running: &ProbeRuntime) {
        *running.target.write() = self.connector.clone();
    }

    pub(in crate::wireguard) async fn start(&self) -> io::Result<ProbeRuntime> {
        let listener = TcpListener::bind(self.config.listen).await?;
        let secret = Arc::new(self.config.secret.clone());
        let target = Arc::new(parking_lot::RwLock::new(self.connector.clone()));
        let task = tokio::spawn(serve(listener, secret, target.clone()));
        Ok(ProbeRuntime {
            config: self.config.clone(),
            target,
            _task: AbortOnDropHandle::new(task),
        })
    }
}

async fn serve(listener: TcpListener, secret: Arc<String>, connector: Target) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _result = listener.accept() => match _result {
                Ok((stream, _)) if connections.len() < 5 => {
                    connections.spawn(reply(stream, secret.clone(), connector.read().clone()));
                }
                Ok(_) => {}
                Err(_) => return,
            },
            _ = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

async fn reply(
    mut stream: TcpStream,
    secret: Arc<String>,
    connector: Arc<Connector>,
) -> io::Result<()> {
    // Request: 64-byte session secret, IPv6 or IPv4-mapped address, big-endian timeout in ms.
    let mut request = [0; 82];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut request)).await??;
    let (target, timeout) = parse_request(&request, &secret)?;
    let result = tokio::select! {
        _result = connector.echo(target, timeout) => _result,
        _ = stream.read_u8() => return Ok(()),
    };
    let mut response = [0; 9];
    match result {
        Ok(elapsed) => response[1..].copy_from_slice(&(elapsed.as_micros() as u64).to_be_bytes()),
        Err(error) if error.kind() == io::ErrorKind::TimedOut => response[0] = 1,
        Err(_) => response[0] = 2,
    }
    // A disconnected requester cannot carry over a result to the next session.
    tokio::time::timeout(Duration::from_secs(1), stream.write_all(&response)).await?
}
fn parse_request(request: &[u8; 82], secret: &str) -> io::Result<(IpAddr, Duration)> {
    let (token, payload) = request.split_at(64);
    let (address, timeout) = payload.split_at(16);
    if aws_lc_rs::constant_time::verify_slices_are_equal(token, secret.as_bytes()).is_err() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let address: [u8; 16] = address.try_into().expect("fixed request length");
    let target = IpAddr::V6(Ipv6Addr::from(address)).to_canonical();
    let timeout_ms = u16::from_be_bytes(timeout.try_into().expect("fixed request length"));
    if !(250..=10_000).contains(&timeout_ms)
        || target.is_unspecified()
        || target.is_loopback()
        || target.is_multicast()
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let timeout = Duration::from_millis(u64::from(timeout_ms));
    Ok((target, timeout))
}
