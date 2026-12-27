//! WireGuard Generic Netlink v1 attributes from linux/wireguard.h.

use ipnetwork::IpNetwork;
use std::{
    ffi::CStr,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    num::NonZeroU32,
};
use subtle::ConstantTimeEq;

use crate::config::linux_wireguard::Protocol;

use super::{
    DeviceExpectation, WireguardFamily, awg,
    codec::{Attribute, Attributes, Message, Request, invalid, unique},
};

pub(super) const VERSION: u8 = 1;
pub(super) const GET_DEVICE: u8 = 0;
pub(super) const SET_DEVICE: u8 = 1;

const DEVICE_IFINDEX: u16 = 1;
const DEVICE_IFNAME: u16 = 2;
const DEVICE_PRIVATE_KEY: u16 = 3;
const DEVICE_PUBLIC_KEY: u16 = 4;
const DEVICE_FLAGS: u16 = 5;
const DEVICE_LISTEN_PORT: u16 = 6;
const DEVICE_FWMARK: u16 = 7;
const DEVICE_PEERS: u16 = 8;
const REPLACE_PEERS: u32 = 1;

const PEER_PUBLIC_KEY: u16 = 1;
const PEER_PRESHARED_KEY: u16 = 2;
const PEER_FLAGS: u16 = 3;
const PEER_ENDPOINT: u16 = 4;
const PEER_KEEPALIVE: u16 = 5;
const PEER_HANDSHAKE: u16 = 6;
const PEER_RX_BYTES: u16 = 7;
const PEER_TX_BYTES: u16 = 8;
const PEER_PREFIXES: u16 = 9;
const PEER_PROTOCOL_VERSION: u16 = 10;
const REMOVE_PEER: u32 = 1;
const REPLACE_ALLOWED_IPS: u32 = 1 << 1;

const IP_FAMILY: u16 = 1;
const IP_ADDRESS: u16 = 2;
const IP_PREFIX: u16 = 3;
const IPV4: u16 = libc::AF_INET as u16;
const IPV6: u16 = libc::AF_INET6 as u16;
const MAX_PREFIXES: usize = 256;

#[derive(Clone, Copy)]
pub(in super::super) struct PeerConfig<'a> {
    pub(in super::super) public_key: &'a [u8; 32],
    pub(in super::super) preshared_key: Option<&'a [u8; 32]>,
    pub(in super::super) endpoint: Option<SocketAddr>,
    pub(in super::super) keepalive: u32,
    pub(in super::super) allowed_ips: &'a [IpNetwork],
}

pub(in super::super) enum DeviceChanges<'a> {
    SocketPreset {
        listen_port: u16,
        fwmark: u32,
    },
    SocketPort {
        listen_port: u16,
    },
    Configure(DeviceConfig<'a>),
    Clear,
    ConfigureIdentity {
        private_key: &'a [u8; 32],
        peers: &'a [PeerConfig<'a>],
    },
    ClearIdentity {
        private_key: bool,
        peers: &'a [[u8; 32]],
    },
}

pub(super) fn select_interface(request: &mut Request, index: NonZeroU32) -> io::Result<()> {
    request.attribute(DEVICE_IFINDEX, &index.get().to_ne_bytes())
}

pub(super) fn set_interface(
    request: &mut Request,
    index: NonZeroU32,
    protocol: Protocol,
    changes: DeviceChanges<'_>,
) -> io::Result<()> {
    use DeviceChanges::*;
    select_interface(request, index)?;
    match changes {
        SocketPreset {
            listen_port,
            fwmark,
        } => socket_settings(request, listen_port, fwmark),
        SocketPort { listen_port } => {
            request.attribute(DEVICE_LISTEN_PORT, &listen_port.to_ne_bytes())
        }
        ConfigureIdentity { private_key, peers } => {
            request.attribute(DEVICE_PRIVATE_KEY, private_key)?;
            encode_device_peers(request, protocol, peers)
        }
        ClearIdentity { private_key, peers } => clear_identity(request, private_key, peers),
        Configure(config) => config.encode(request, protocol),
        Clear => replace_device(request, &[0; 32], 0, 0),
    }
}
pub(in super::super) struct DeviceConfig<'a> {
    pub(in super::super) private_key: &'a [u8; 32],
    pub(in super::super) listen_port: u16,
    pub(in super::super) fwmark: u32,
    pub(in super::super) peers: &'a [PeerConfig<'a>],
}
impl DeviceConfig<'_> {
    fn encode(self, request: &mut Request, protocol: Protocol) -> io::Result<()> {
        replace_device(request, self.private_key, self.listen_port, self.fwmark)?;
        encode_device_peers(request, protocol, self.peers)
    }
}
fn replace_device(
    request: &mut Request,
    private_key: &[u8; 32],
    port: u16,
    mark: u32,
) -> io::Result<()> {
    request.attribute(DEVICE_FLAGS, &REPLACE_PEERS.to_ne_bytes())?;
    request.attribute(DEVICE_PRIVATE_KEY, private_key)?;
    socket_settings(request, port, mark)
}
fn socket_settings(request: &mut Request, port: u16, mark: u32) -> io::Result<()> {
    request.attribute(DEVICE_LISTEN_PORT, &port.to_ne_bytes())?;
    request.attribute(DEVICE_FWMARK, &mark.to_ne_bytes())
}

fn encode_device_peers(
    request: &mut Request,
    protocol: Protocol,
    peers: &[PeerConfig<'_>],
) -> io::Result<()> {
    request.nested(DEVICE_PEERS, |request| {
        for peer in peers {
            request.nested(0, |request| encode_peer(request, protocol, *peer))?;
        }
        Ok(())
    })
}

fn clear_identity(request: &mut Request, private_key: bool, peers: &[[u8; 32]]) -> io::Result<()> {
    if private_key {
        request.attribute(DEVICE_PRIVATE_KEY, &[0; 32])?;
    }
    if !peers.is_empty() {
        request.nested(DEVICE_PEERS, |request| {
            for public_key in peers {
                request.nested(0, |request| {
                    request.attribute(PEER_PUBLIC_KEY, public_key)?;
                    request.attribute(PEER_FLAGS, &REMOVE_PEER.to_ne_bytes())
                })?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn encode_peer(request: &mut Request, protocol: Protocol, peer: PeerConfig<'_>) -> io::Result<()> {
    if peer.allowed_ips.is_empty() || peer.allowed_ips.len() > MAX_PREFIXES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "unsupported WireGuard peer prefix count",
        ));
    }
    request.attribute(PEER_PUBLIC_KEY, peer.public_key)?;
    request.attribute(PEER_PRESHARED_KEY, peer.preshared_key.unwrap_or(&[0; 32]))?;
    request.attribute(PEER_FLAGS, &REPLACE_ALLOWED_IPS.to_ne_bytes())?;
    put_keepalive(request, protocol, peer.keepalive)?;
    if let Some(endpoint) = peer.endpoint {
        put_endpoint(request, endpoint)?;
    }
    request.nested(PEER_PREFIXES, |request| {
        for prefix in peer.allowed_ips {
            request.nested(0, |request| put_prefix(request, *prefix))?;
        }
        Ok(())
    })
}

fn put_keepalive(request: &mut Request, protocol: Protocol, keepalive: u32) -> io::Result<()> {
    match protocol {
        Protocol::Wireguard => {
            let keepalive = u16::try_from(keepalive)
                .map_err(|_| invalid("invalid plain WireGuard peer keepalive"))?;
            request.attribute(PEER_KEEPALIVE, &keepalive.to_ne_bytes())?;
        }
        Protocol::Amneziawg => request.attribute(PEER_KEEPALIVE, &keepalive.to_ne_bytes())?,
    }
    Ok(())
}

fn put_endpoint(request: &mut Request, endpoint: SocketAddr) -> io::Result<()> {
    let mut bytes = [0; 28];
    bytes[2..4].copy_from_slice(&endpoint.port().to_be_bytes());
    let length = match endpoint {
        SocketAddr::V4(address) => {
            bytes[..2].copy_from_slice(&IPV4.to_ne_bytes());
            bytes[4..8].copy_from_slice(&address.ip().octets());
            16
        }
        SocketAddr::V6(address) => {
            bytes[..2].copy_from_slice(&IPV6.to_ne_bytes());
            bytes[4..8].copy_from_slice(&address.flowinfo().to_be_bytes());
            bytes[8..24].copy_from_slice(&address.ip().octets());
            bytes[24..28].copy_from_slice(&address.scope_id().to_ne_bytes());
            28
        }
    };
    request.attribute(PEER_ENDPOINT, &bytes[..length])
}

fn put_prefix(request: &mut Request, prefix: IpNetwork) -> io::Result<()> {
    match prefix.network() {
        IpAddr::V4(address) => {
            request.attribute(IP_FAMILY, &IPV4.to_ne_bytes())?;
            request.attribute(IP_ADDRESS, &address.octets())?;
        }
        IpAddr::V6(address) => {
            request.attribute(IP_FAMILY, &IPV6.to_ne_bytes())?;
            request.attribute(IP_ADDRESS, &address.octets())?;
        }
    }
    request.attribute(IP_PREFIX, &[prefix.prefix()])
}

pub(in super::super) struct DeviceSnapshot {
    pub(in super::super) index: NonZeroU32,
    pub(in super::super) name: Vec<u8>,
    pub(in super::super) has_private_key: bool,
    pub(in super::super) public_key: Option<[u8; 32]>,
    pub(in super::super) listen_port: u16,
    pub(in super::super) fwmark: u32,
    pub(in super::super) peers: Vec<PeerSnapshot>,
}

pub(in super::super) struct PeerSnapshot {
    pub(in super::super) public_key: [u8; 32],
    pub(in super::super) has_preshared_key: bool,
    pub(in super::super) preshared_key_matches: bool,
    pub(in super::super) endpoint: Option<SocketAddr>,
    pub(in super::super) keepalive: u32,
    pub(in super::super) allowed_ips: Vec<IpNetwork>,
    pub(in super::super) last_handshake: Option<u64>,
    pub(in super::super) rx_bytes: u64,
    pub(in super::super) tx_bytes: u64,
}

pub(super) struct DeviceDump<'a> {
    index: NonZeroU32,
    expected: DeviceExpectation<'a>,
    attributes: DeviceAttributes,
    peers: Vec<PeerSnapshot>,
}

#[derive(Default)]
struct DeviceAttributes {
    index: Option<u32>,
    name: Option<Vec<u8>>,
    has_private_key: Option<bool>,
    public_key: Option<[u8; 32]>,
    listen_port: Option<u16>,
    fwmark: Option<u32>,
}

impl<'a> DeviceDump<'a> {
    pub(super) fn new(index: NonZeroU32, expected: DeviceExpectation<'a>) -> Self {
        Self {
            index,
            expected,
            attributes: DeviceAttributes::default(),
            peers: Vec::new(),
        }
    }

    pub(super) fn receive(
        &mut self,
        family: WireguardFamily,
        reply: Message<'_>,
    ) -> io::Result<()> {
        let attrs = device_attributes(family, &reply)?;
        let mut fragment = DeviceAttributes::default();
        let mut peers = None;
        #[cfg(feature = "amneziawg")]
        let mut profile = self.profile();
        for attribute in attrs {
            let attribute = attribute?;
            match attribute.kind {
                DEVICE_PEERS => unique(&mut peers, attribute.nested()?)?,
                #[cfg(feature = "amneziawg")]
                9..=34 if profile.is_some() => profile.as_mut().unwrap().read(attribute)?,
                _ => fragment.read(attribute)?,
            }
        }
        #[cfg(feature = "amneziawg")]
        if let Some(profile) = profile {
            profile.finish(fragment.index.is_some() || self.attributes.index.is_none())?;
        }
        self.merge_fragment(fragment, peers, family.1)
    }

    #[cfg(feature = "amneziawg")]
    fn profile(&self) -> Option<awg::ProfileReadback<'a>> {
        self.expected.amnezia.map(|profile| {
            awg::ProfileReadback::new(&profile.settings, profile.protection.as_deref())
        })
    }
    fn merge_fragment(
        &mut self,
        fragment: DeviceAttributes,
        peers: Option<Attributes<'_>>,
        protocol: Protocol,
    ) -> io::Result<()> {
        if fragment
            .index
            .is_some_and(|index| index != self.index.get())
        {
            return Err(invalid("WireGuard replied for a different interface index"));
        }
        self.attributes.merge(fragment)?;
        if self.attributes.index.is_none() || self.attributes.name.is_none() {
            return Err(invalid("missing identity in WireGuard device reply"));
        }
        if let Some(peers) = peers {
            self.read_peers(peers, protocol)?;
        }
        Ok(())
    }

    fn read_peers(&mut self, peers: Attributes<'_>, protocol: Protocol) -> io::Result<()> {
        for peer in peers {
            let peer = peer?;
            let key = peer_key(&peer)?;
            let psk = self
                .expected
                .peers
                .iter()
                .find(|p| p.public_key.0 == key)
                .and_then(|p| p.preshared_key.as_ref().map(|k| &k.0))
                .or(self.expected.psk);
            let update = PeerReadback::parse(peer.nested()?, psk, protocol)?;
            self.add_peer(key, update)?;
        }
        Ok(())
    }
    fn add_peer(&mut self, key: [u8; 32], update: PeerReadback) -> io::Result<()> {
        if let Some(current) = self.peers.iter_mut().find(|p| p.public_key == key) {
            update.extend(current)?;
        } else {
            if self.peers.len() == 64 {
                return Err(invalid("native WireGuard peer limit exceeded"));
            }
            self.peers.push(update.finish()?);
        }
        Ok(())
    }

    pub(super) fn finish(self) -> io::Result<DeviceSnapshot> {
        let attributes = self.attributes;
        Ok(DeviceSnapshot {
            index: self.index,
            name: attributes
                .name
                .ok_or_else(|| invalid("missing WireGuard device name"))?,
            has_private_key: attributes.has_private_key.unwrap_or(false),
            public_key: attributes.public_key,
            listen_port: attributes
                .listen_port
                .ok_or_else(|| invalid("missing WireGuard listen port"))?,
            fwmark: attributes
                .fwmark
                .ok_or_else(|| invalid("missing WireGuard socket mark"))?,
            peers: self.peers,
        })
    }
}

impl DeviceAttributes {
    fn read(&mut self, attribute: Attribute<'_>) -> io::Result<()> {
        match attribute.kind {
            DEVICE_IFINDEX => unique(&mut self.index, u32::from_ne_bytes(attribute.scalar()?))?,
            DEVICE_IFNAME => unique(&mut self.name, device_name(attribute)?)?,
            DEVICE_PRIVATE_KEY => unique(&mut self.has_private_key, nonzero_key(&attribute)?)?,
            DEVICE_PUBLIC_KEY => unique(&mut self.public_key, attribute.scalar()?)?,
            DEVICE_LISTEN_PORT => unique(
                &mut self.listen_port,
                u16::from_ne_bytes(attribute.scalar()?),
            )?,
            DEVICE_FWMARK => unique(&mut self.fwmark, u32::from_ne_bytes(attribute.scalar()?))?,
            _ => {}
        }
        Ok(())
    }

    fn merge(&mut self, fragment: Self) -> io::Result<()> {
        merge_fragment(&mut self.index, fragment.index)?;
        merge_fragment(&mut self.name, fragment.name)?;
        merge_fragment(&mut self.has_private_key, fragment.has_private_key)?;
        merge_fragment(&mut self.public_key, fragment.public_key)?;
        merge_fragment(&mut self.listen_port, fragment.listen_port)?;
        merge_fragment(&mut self.fwmark, fragment.fwmark)
    }
}

fn merge_fragment<T: PartialEq>(current: &mut Option<T>, next: Option<T>) -> io::Result<()> {
    match (current.as_ref(), next) {
        (Some(existing), Some(value)) if existing != &value => {
            Err(invalid("WireGuard device changed during its netlink dump"))
        }
        (None, Some(value)) => {
            *current = Some(value);
            Ok(())
        }
        _ => Ok(()),
    }
}

fn device_name(attribute: Attribute<'_>) -> io::Result<Vec<u8>> {
    let name = CStr::from_bytes_with_nul(attribute.data)
        .map_err(|_| invalid("invalid WireGuard device name"))?
        .to_bytes();
    if attribute.flags != 0 || name.is_empty() || name.len() >= libc::IFNAMSIZ {
        return Err(invalid("invalid WireGuard device name"));
    }
    Ok(name.to_vec())
}

fn device_attributes<'a>(
    family: WireguardFamily,
    reply: &Message<'a>,
) -> io::Result<Attributes<'a>> {
    if reply.kind != family.0 {
        return Err(invalid("unexpected WireGuard family in device reply"));
    }
    reply.generic(GET_DEVICE, family.version())
}
fn peer_key(peer: &Attribute<'_>) -> io::Result<[u8; 32]> {
    if peer.kind != 0 {
        return Err(invalid("invalid WireGuard peer list item"));
    }
    let mut key = None;
    for attribute in peer.nested()? {
        let attribute = attribute?;
        if attribute.kind == PEER_PUBLIC_KEY {
            unique(&mut key, attribute.scalar::<32>()?)?;
        }
    }
    key.ok_or_else(|| invalid("missing WireGuard peer key"))
}
fn nonzero_key(attribute: &Attribute<'_>) -> io::Result<bool> {
    if attribute.flags != 0 || attribute.data.len() != 32 {
        return Err(invalid("invalid WireGuard secret key attribute"));
    }
    Ok(attribute.data.iter().any(|byte| *byte != 0))
}
mod peer;
use peer::PeerReadback;

#[cfg(test)]
mod tests;
