//! Bridges smoltcp and the bounded packet output queue.

use crate::{atomic::AtomicU64, ip_stack::packet::PacketBuffer};
use smoltcp::{
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    time::Instant,
};
use std::sync::{Arc, atomic::Ordering};
use tokio::sync::mpsc;

use crate::ip_stack::packet::PeerBinding;
use smoltcp::iface::SocketHandle;
use std::{collections::HashMap, net::SocketAddr};

type TcpOwners = HashMap<(SocketAddr, SocketAddr), (SocketHandle, PeerBinding)>;

pub(super) struct QueueDevice {
    pub(super) owners: TcpOwners,
    pub(super) packet: Option<PacketBuffer>,
    pub(super) output: mpsc::Sender<PacketBuffer>,
    pub(super) probes: Arc<super::echo::Probes>,
    pub(super) mtu: usize,
    pub(super) drops: Arc<AtomicU64>,
}
impl QueueDevice {
    pub(super) fn track_owner(
        &mut self,
        handle: SocketHandle,
        info: &super::frame::PacketInfo,
        peer: &PeerBinding,
    ) {
        if peer.0.is_some() {
            self.owners
                .insert((info.target, info.source), (handle, peer.clone()));
        }
    }

    pub(super) fn retain_owners(&mut self, tcp: &HashMap<SocketHandle, super::flows::TcpEntry>) {
        self.owners.retain(|pair, (handle, owner)| {
            tcp.get(handle).is_some_and(|entry| {
                *pair == (entry.local, entry.remote) && entry.peer.same_peer(owner)
            })
        });
    }

    fn emit_tcp(&self, mut packet: PacketBuffer, immediate: Option<PeerBinding>) {
        if let Some(peer) = immediate {
            packet.peer = peer;
        } else if !self.owners.is_empty() {
            // smoltcp can emit data, retransmissions and timers outside receive().
            let Some(info) = super::frame::packet_info(&packet) else {
                self.drops.fetch_add(1, Ordering::Relaxed);
                return;
            };
            if let Some((_, owner)) = self.owners.get(&(info.source, info.target)) {
                packet.peer = owner.clone();
            }
        }
        self.emit(packet);
    }

    pub(super) fn emit(&self, packet: PacketBuffer) {
        if packet.peer.retired() || packet.len() > self.mtu || self.output.try_send(packet).is_err()
        {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }
}
pub(super) struct Rx(PacketBuffer);
pub(super) struct Tx<'a>(&'a QueueDevice, Option<PeerBinding>);
impl RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = PacketBuffer::with_capacity(len);
        packet.resize(len);
        let result = f(&mut packet);
        self.0.emit_tcp(packet, self.1);
        result
    }
}
impl Device for QueueDevice {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        let packet = self.packet.take()?;
        let owner = packet.peer.clone();
        Some((Rx(packet), Tx(self, Some(owner))))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(self, None))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}
