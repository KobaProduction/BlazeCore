//! GotaTun adapters for the shared WireGuard packet channels and UDP transport.

use std::{io, net::SocketAddr, sync::atomic::Ordering};

use gotatun::{
    packet::{Ip, Packet, PacketBufPool},
    tun::{IpRecv, IpSend, MtuWatcher, OutboundPacket},
    udp::{UdpRecv, UdpSend, UdpTransportFactory, UdpTransportFactoryParams},
};

use super::super::io::{Factory, IpSink, IpSource, UdpReceiver, UdpSender};

impl IpSink {
    async fn deliver(&self, packet: crate::ip_stack::packet::PacketBuffer) -> io::Result<()> {
        if self.budget.is_some() {
            return self.try_deliver(packet);
        }
        self.sender
            .send(packet)
            .await
            .map_err(|_| io::ErrorKind::BrokenPipe)?;
        self.notify();
        Ok(())
    }

    fn try_deliver(&self, packet: crate::ip_stack::packet::PacketBuffer) -> io::Result<()> {
        match self.sender.try_send(packet) {
            Ok(()) => {
                self.notify();
                Ok(())
            }
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                self.drops.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                Err(io::ErrorKind::BrokenPipe.into())
            }
        }
    }
}
fn peer_meter(peer: &dyn gotatun::noise::PeerTraffic) -> Option<&super::super::traffic::PeerMeter> {
    (peer as &dyn std::any::Any).downcast_ref()
}

impl IpSend for IpSink {
    async fn send(&mut self, packet: Packet<Ip>) -> io::Result<()> {
        self.send_from_peer(packet, None).await
    }

    async fn send_from_peer(
        &mut self,
        packet: Packet<Ip>,
        peer: Option<std::sync::Arc<dyn gotatun::noise::PeerTraffic>>,
    ) -> io::Result<()> {
        let meter = peer.as_deref().and_then(peer_meter);
        let packet = packet.into_bytes();
        if packet.len() > self.mtu as usize {
            self.drops.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let Some(packet) = self.packet(&packet, meter) else {
            self.drops.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };
        self.deliver(packet).await
    }
}

impl IpRecv for IpSource {
    async fn recv<'a>(
        &'a mut self,
        pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = Packet<Ip>> + Send + 'a> {
        Ok(self.recv_bound(pool).await?.map(|(packet, _)| packet))
    }

    async fn recv_bound<'a>(
        &'a mut self,
        pool: &mut PacketBufPool,
    ) -> io::Result<impl Iterator<Item = OutboundPacket> + Send + 'a> {
        let packet = self
            .receiver
            .recv()
            .await
            .ok_or(io::ErrorKind::BrokenPipe)?;
        #[cfg(any(test, feature = "flow-stack", not(target_os = "linux")))]
        let retired = packet.peer.0.as_ref().map(|peer| peer.retired.clone());
        #[cfg(not(any(test, feature = "flow-stack", not(target_os = "linux"))))]
        let retired = None;
        let packet = pool
            .get()
            .overwrite_with(&*packet)
            .try_into_ip()
            .map_err(io::Error::other)?;
        Ok(std::iter::once((packet, retired)))
    }
    fn mtu(&self) -> MtuWatcher {
        MtuWatcher::new(self.mtu)
    }
}

impl UdpTransportFactory for Factory {
    type Send = UdpSender;
    type Recv = UdpReceiver;
    async fn bind(
        &mut self,
        _: &UdpTransportFactoryParams,
    ) -> io::Result<(UdpSender, UdpReceiver)> {
        self.take_pair().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Unsupported,
                "WireGuard socket reconfiguration requires reload",
            )
        })
    }
}

impl UdpSend for UdpSender {
    type SendManyBuf = ();
    async fn send_to(&self, packet: Packet, target: SocketAddr) -> io::Result<()> {
        self.send_datagram(&packet, target).await
    }
    fn local_addr(&self) -> io::Result<Option<SocketAddr>> {
        match self {
            Self::Direct(socket) => socket.local_addr(),
            Self::Detour(_) => Ok(None),
        }
    }
}

impl UdpRecv for UdpReceiver {
    type RecvManyBuf = ();
    async fn recv_from(&mut self, pool: &mut PacketBufPool) -> io::Result<(Packet, SocketAddr)> {
        match self {
            Self::Direct(socket) => {
                let mut packet = pool.get();
                let (len, source) = socket.recv_datagram(packet.buf_mut()).await?;
                packet.truncate(len);
                Ok((packet, source))
            }
            Self::Detour(receiver) => {
                let (packet, source) = receiver.recv_datagram().await?;
                Ok((pool.get().overwrite_with(packet.as_slice()), source))
            }
        }
    }
}
