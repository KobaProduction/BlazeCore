//! Schedules packet batches, socket timers, and commands from async tasks.

use super::{
    AcceptedTcp, Command, FlowCounts, QUEUE_CAPACITY, device::QueueDevice, flows::FlowTable,
    frame::packet_info, now,
};
use crate::{
    ip_stack::{
        packet::PacketBuffer,
        wake::{Wake, WakeReceiver},
    },
    resources::PacketResourceLimits,
};
use smoltcp::{
    iface::{Config, Interface},
    wire::{HardwareAddress, IpCidr, IpProtocol},
};
use std::{
    io,
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::sync::mpsc;

pub(super) struct Settings {
    pub(super) addresses: Vec<IpAddr>,
    pub(super) inbound: bool,
    pub(super) limits: PacketResourceLimits,
}

pub(super) struct Channels {
    pub(super) wake_rx: WakeReceiver,
    pub(super) input: mpsc::Receiver<PacketBuffer>,
    pub(super) replies: mpsc::Receiver<PacketBuffer>,
    pub(super) commands: mpsc::Receiver<Command>,
    pub(super) accepted: mpsc::Sender<AcceptedTcp>,
    pub(super) inbound_udp: mpsc::Sender<PacketBuffer>,
}

pub(super) struct State {
    pub(super) running: Arc<AtomicBool>,
    pub(super) wake: Wake,
    pub(super) counts: Arc<FlowCounts>,
}
pub(super) fn run(
    mut device: QueueDevice,
    settings: Settings,
    mut channels: Channels,
    state: State,
) {
    let inbound = settings.inbound;
    let mut iface = interface(&mut device, &settings.addresses, inbound);
    let mut flows = FlowTable::new(settings.addresses, settings.limits, state.wake);
    while state.running.load(Ordering::Acquire) && channels.wake_rx.drain().is_ok() {
        let work = process_batch(&mut channels, &mut iface, &mut flows, &mut device, inbound);
        let local_work = flows.reconcile(&state.counts);
        if !state.running.load(Ordering::Acquire) {
            break;
        }
        if work >= QUEUE_CAPACITY || local_work || !channels.commands.is_empty() {
            continue;
        }
        if !wait(&channels, &mut flows, &mut iface) {
            break;
        }
    }
}
fn wait(channels: &Channels, flows: &mut FlowTable, iface: &mut Interface) -> bool {
    let delay = flows.next_delay(iface, now());
    if let Err(error) = channels.wake_rx.wait(-1, delay.map(Into::into))
        && error.kind() != io::ErrorKind::Interrupted
    {
        return false;
    }
    true
}
fn process_batch(
    channels: &mut Channels,
    iface: &mut Interface,
    flows: &mut FlowTable,
    device: &mut QueueDevice,
    inbound: bool,
) -> usize {
    drain_commands(&mut channels.commands, iface, flows, device);
    iface.poll_maintenance(now());
    let received = receive_batch(channels, iface, flows, device, inbound);
    flows.pump(device);
    let replied = emit_replies(&mut channels.replies, device);
    flows.flush_egress(iface, device);
    received + replied
}

fn interface(device: &mut QueueDevice, addresses: &[IpAddr], inbound: bool) -> Interface {
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = rand::random();
    let mut iface = Interface::new(config, device, now());
    // /0 routes and any_ip allow transparent inbound targets; active dials always bind an explicit local address.
    for address in addresses {
        iface.update_ip_addrs(|list| {
            list.push(IpCidr::new((*address).into(), 0)).unwrap();
        });
        match address {
            IpAddr::V4(ip) => {
                iface.routes_mut().add_default_ipv4_route(*ip).unwrap();
            }
            IpAddr::V6(ip) => {
                iface.routes_mut().add_default_ipv6_route(*ip).unwrap();
            }
        }
    }
    iface.set_any_ip(inbound);
    iface
}

fn drain_commands(
    commands: &mut mpsc::Receiver<Command>,
    iface: &mut Interface,
    flows: &mut FlowTable,
    device: &QueueDevice,
) {
    for _ in 0..QUEUE_CAPACITY {
        let Ok(command) = commands.try_recv() else {
            break;
        };
        flows.handle_command(command, iface, device);
    }
}

fn receive_batch(
    channels: &mut Channels,
    iface: &mut Interface,
    flows: &mut FlowTable,
    device: &mut QueueDevice,
    inbound: bool,
) -> usize {
    let mut work = 0;
    for _ in 0..QUEUE_CAPACITY {
        let Ok(packet) = channels.input.try_recv() else {
            break;
        };
        work += 1;
        receive_packet(packet, inbound.then_some(&*channels), iface, flows, device);
    }
    work
}

fn receive_packet(
    mut packet: PacketBuffer,
    channels: Option<&Channels>,
    iface: &mut Interface,
    flows: &mut FlowTable,
    device: &mut QueueDevice,
) {
    if packet.peer.retired() || packet.len() <= device.mtu && device.probes.receive(&packet) {
        return;
    }
    let Some(info) = packet_info(&packet).filter(|_| packet.len() <= device.mtu) else {
        device.drops.fetch_add(1, Ordering::Relaxed);
        return;
    };
    packet.retain_range(0..info.length);
    if info.protocol == IpProtocol::Udp {
        if flows.receive_udp(packet, info, channels.map(|c| &c.inbound_udp)) {
            device.drops.fetch_add(1, Ordering::Relaxed);
        }
    } else {
        let accepted = channels.map(|c| &c.accepted);
        flows.receive_tcp(packet, info, iface, device, accepted);
    }
}

fn emit_replies(replies: &mut mpsc::Receiver<PacketBuffer>, device: &QueueDevice) -> usize {
    let mut work = 0;
    for _ in 0..QUEUE_CAPACITY {
        let Ok(packet) = replies.try_recv() else {
            break;
        };
        work += 1;
        device.emit(packet);
    }
    work
}
