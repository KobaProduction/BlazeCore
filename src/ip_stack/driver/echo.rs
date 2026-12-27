//! Matches Echo Replies from the authenticated WireGuard packet input.

use parking_lot::Mutex;
use smoltcp::wire::{Icmpv4Packet, Icmpv6Packet, IpProtocol, Ipv4Packet, Ipv6Packet};
use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    time::{Duration, Instant},
};
use tokio::sync::oneshot;

use crate::ip_stack::packet::PacketBuffer;

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
struct Echo {
    local: IpAddr,
    remote: IpAddr,
    id: u16,
    nonce: [u8; 16],
}

#[derive(Default)]
pub(super) struct Probes(Mutex<HashMap<Echo, oneshot::Sender<Instant>>>);

pub(super) struct Pending<'a> {
    probes: &'a Probes,
    echo: Echo,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.probes.0.lock().remove(&self.echo);
    }
}

type EchoRequest<'a> = (PacketBuffer, oneshot::Receiver<Instant>, Pending<'a>);

impl Probes {
    pub(super) fn request(&self, local: IpAddr, remote: IpAddr) -> io::Result<EchoRequest<'_>> {
        let mut pending = self.0.lock();
        if pending.len() >= 5 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let echo = Echo {
            local,
            remote,
            id: rand::random(),
            nonce: rand::random(),
        };
        let packet = echo.request()?;
        let (send, receive) = oneshot::channel();
        pending.insert(echo, send);
        Ok((packet, receive, Pending { probes: self, echo }))
    }

    pub(super) fn receive(&self, bytes: &[u8]) -> bool {
        if !matches!(
            (
                bytes.first().map(|version| version >> 4),
                bytes.get(9),
                bytes.get(6)
            ),
            (Some(4), Some(1), _) | (Some(6), _, Some(58))
        ) {
            return false;
        }
        let Some(echo) = Echo::reply(bytes) else {
            return false;
        };
        if let Some(reply) = self.0.lock().remove(&echo) {
            let _ = reply.send(Instant::now());
        }
        true
    }
}

impl Echo {
    fn request(self) -> io::Result<PacketBuffer> {
        let mut bytes = Vec::new();
        let builder = match (self.local, self.remote) {
            (IpAddr::V4(local), IpAddr::V4(remote)) => {
                etherparse::PacketBuilder::ipv4(local.octets(), remote.octets(), 64)
                    .icmpv4_echo_request(self.id, 0)
                    .write(&mut bytes, &self.nonce)
            }
            (IpAddr::V6(local), IpAddr::V6(remote)) => {
                etherparse::PacketBuilder::ipv6(local.octets(), remote.octets(), 64)
                    .icmpv6_echo_request(self.id, 0)
                    .write(&mut bytes, &self.nonce)
            }
            _ => return Err(io::ErrorKind::AddrNotAvailable.into()),
        };
        builder.map_err(io::Error::other)?;
        Ok(PacketBuffer::copy_from_slice(&bytes))
    }

    fn reply(bytes: &[u8]) -> Option<Self> {
        match bytes.first()? >> 4 {
            4 => Self::reply_v4(bytes),
            6 => Self::reply_v6(bytes),
            _ => None,
        }
    }
    fn reply_v4(bytes: &[u8]) -> Option<Self> {
        let packet = Ipv4Packet::new_checked(bytes).ok()?;
        if packet.next_header() != IpProtocol::Icmp
            || packet.frag_offset() != 0
            || packet.more_frags()
            || !packet.verify_checksum()
            || !Icmpv4Packet::new_checked(packet.payload())
                .ok()?
                .verify_checksum()
        {
            return None;
        }
        Self::decode(
            packet.src_addr().into(),
            packet.dst_addr().into(),
            packet.payload(),
            0,
        )
    }
    fn reply_v6(bytes: &[u8]) -> Option<Self> {
        let packet = Ipv6Packet::new_checked(bytes).ok()?;
        if packet.next_header() != IpProtocol::Icmpv6
            || !Icmpv6Packet::new_checked(packet.payload())
                .ok()?
                .verify_checksum(&packet.src_addr(), &packet.dst_addr())
        {
            return None;
        }
        Self::decode(
            packet.src_addr().into(),
            packet.dst_addr().into(),
            packet.payload(),
            129,
        )
    }
    fn decode(remote: IpAddr, local: IpAddr, payload: &[u8], expected_type: u8) -> Option<Self> {
        let [kind, 0, _, _, hi, lo, 0, 0, nonce @ ..] = payload else {
            return None;
        };
        (*kind == expected_type).then_some(Self {
            local,
            remote,
            id: u16::from_be_bytes([*hi, *lo]),
            nonce: nonce.try_into().ok()?,
        })
    }
}

pub(super) async fn measure(
    probes: &Probes,
    replies: &tokio::sync::mpsc::Sender<PacketBuffer>,
    wake: &crate::ip_stack::wake::Wake,
    local: IpAddr,
    remote: IpAddr,
    timeout: Duration,
) -> io::Result<Duration> {
    let (packet, receive, _pending) = probes.request(local, remote)?;
    let start = Instant::now();
    tokio::time::timeout(timeout, async {
        replies
            .send(packet)
            .await
            .map_err(|_| io::ErrorKind::NotConnected)?;
        wake.notify();
        let reply = receive.await.map_err(|_| io::ErrorKind::NotConnected)?;
        Ok(reply.saturating_duration_since(start))
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ip_stack::driver::PacketStack;
    use crate::resources::PacketResourceLimits;

    #[tokio::test]
    async fn icmp_probe_waits_for_matching_egress_reply_and_times_out_without_it() {
        let local = [10, 7, 0, 2];
        let remote = [10, 7, 0, 1];
        let mut stack = test_stack(local);
        let mut outputs = stack.output.take().unwrap();
        let handle = stack.handle.clone();
        let probe = tokio::spawn(async move {
            handle
                .echo(local.into(), remote.into(), Duration::from_secs(2))
                .await
        });
        let request = next_request(&mut outputs).await;
        let (id, nonce) = echo_fields(&request);
        send_reply(&stack, remote, local, id.wrapping_add(1), nonce).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(!probe.is_finished());
        send_reply(&stack, remote, local, id, nonce).await;
        assert!(probe.await.unwrap().unwrap() >= Duration::from_millis(40));
        expect_timeout(&stack, local, remote).await;
    }
    fn test_stack(local: [u8; 4]) -> PacketStack {
        PacketStack::new(
            vec![local.into()],
            1500,
            false,
            PacketResourceLimits::default(),
        )
        .unwrap()
    }
    async fn next_request(outputs: &mut tokio::sync::mpsc::Receiver<PacketBuffer>) -> PacketBuffer {
        tokio::time::timeout(Duration::from_secs(1), outputs.recv())
            .await
            .unwrap()
            .unwrap()
    }
    fn echo_fields(request: &PacketBuffer) -> (u16, &[u8]) {
        let ip = Ipv4Packet::new_checked(&request[..]).unwrap();
        let payload = ip.payload();
        assert_eq!(ip.next_header(), IpProtocol::Icmp);
        assert_eq!(payload[0], 8);
        let id = u16::from_be_bytes([payload[4], payload[5]]);
        (id, &payload[8..])
    }
    async fn send_reply(
        stack: &PacketStack,
        remote: [u8; 4],
        local: [u8; 4],
        id: u16,
        nonce: &[u8],
    ) {
        let mut reply = Vec::new();
        etherparse::PacketBuilder::ipv4(remote, local, 64)
            .icmpv4_echo_reply(id, 0)
            .write(&mut reply, nonce)
            .unwrap();
        stack
            .input
            .send(PacketBuffer::copy_from_slice(&reply))
            .await
            .unwrap();
        stack.handle.wake.notify();
    }
    async fn expect_timeout(stack: &PacketStack, local: [u8; 4], remote: [u8; 4]) {
        let failed = stack
            .handle
            .echo(local.into(), remote.into(), Duration::from_millis(30))
            .await;
        assert_eq!(failed.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
