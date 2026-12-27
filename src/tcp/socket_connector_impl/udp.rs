use super::udp_options::open_direct_udp_socket;
use super::*;
impl SocketConnectorImpl {
    async fn resolve_udp(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
    ) -> io::Result<SocketAddr> {
        debug!(
            "[SocketConnector] connect_udp_bidirectional called, target: {}",
            target.location()
        );

        let remote_addr = self
            .egress
            .resolve_direct_udp_peer(
                resolver,
                target.location(),
                target.resolved_addr(),
                self.direct_ip_family,
            )
            .await?;
        self.direct_udp_options.check_peer(remote_addr)?;
        Ok(remote_addr)
    }
    fn socket_state(
        &self,
        remote_addr: SocketAddr,
        mode: DirectUdpMode,
    ) -> io::Result<UdpSocketState> {
        let bind_interface = self.bind_interface.clone();
        let socket = if matches!(mode, DirectUdpMode::DeferredPeerOnly) {
            UdpSocketState::Deferred {
                egress: self.egress.clone(),
                bind_interface,
                options: self.direct_udp_options,
                reader: None,
            }
        } else {
            open_direct_udp_socket(
                &self.egress,
                remote_addr,
                bind_interface,
                self.direct_udp_options,
            )?
        };
        Ok(socket)
    }
    pub(super) async fn open_direct_udp(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
        mode: DirectUdpMode,
    ) -> std::io::Result<UnconnectedUdpSocket> {
        let remote_addr = self.resolve_udp(resolver, &target).await?;
        let socket = self.socket_state(remote_addr, mode)?;
        // Plain Direct permits replies from a different source, including for bound interfaces.
        // Profiled Direct checks each received datagram against the resolved target.
        Ok(UnconnectedUdpSocket {
            socket,
            destination: remote_addr,
            peer_only: !matches!(mode, DirectUdpMode::Unrestricted),
        })
    }
}

impl UdpSocketState {
    fn activate(&mut self, peer: SocketAddr) -> io::Result<()> {
        let Self::Deferred {
            egress,
            bind_interface,
            options,
            reader,
        } = self
        else {
            return Ok(());
        };
        let result = open_direct_udp_socket(egress, peer, bind_interface.take(), *options);
        let reader = reader.take();
        *self = Self::Closed;
        let result = result.map(|socket| *self = socket);
        if let Some(reader) = reader {
            reader.wake();
        }
        result
    }
    fn poll_socket(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<&UdpSocket>> {
        match self {
            UdpSocketState::Open { socket, .. } => Poll::Ready(Ok(socket)),
            UdpSocketState::Deferred { reader, .. } => {
                match reader {
                    Some(reader) => reader.clone_from(cx.waker()),
                    None => *reader = Some(cx.waker().clone()),
                }
                Poll::Pending
            }
            UdpSocketState::Closed => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
        }
    }
}
impl UnconnectedUdpSocket {
    fn open_for_write(&mut self) -> io::Result<(&UdpSocket, &mut Option<LimitedUdpHop>)> {
        self.socket.activate(self.destination)?;
        match &mut self.socket {
            UdpSocketState::Open { socket, hop } => Ok((socket, hop)),
            _ => Err(std::io::ErrorKind::BrokenPipe.into()),
        }
    }
}

pub(super) fn same_udp_peer(source: SocketAddr, destination: SocketAddr) -> bool {
    let destination_ip = destination.ip().to_canonical();
    if source.port() != destination.port() || source.ip().to_canonical() != destination_ip {
        return false;
    }
    match (source, destination) {
        (SocketAddr::V6(source), SocketAddr::V6(destination)) if destination_ip.is_ipv6() => {
            let scoped = destination.ip().is_unicast_link_local() || destination.scope_id() != 0;
            !scoped || source.scope_id() == destination.scope_id()
        }
        _ => true,
    }
}

impl crate::async_stream::AsyncReadMessage for UnconnectedUdpSocket {
    fn read_message_eof_on_empty(&self) -> bool {
        false
    }
    fn poll_read_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let socket = ready!(this.socket.poll_socket(cx))?;
        let filled = buf.filled().len();
        for _ in 0..8 {
            let addr = ready!(socket.poll_recv_from(cx, buf))?;
            if !this.peer_only || same_udp_peer(addr, this.destination) {
                log::debug!(
                    "[UnconnectedUdp] Received {} bytes from {} (target: {})",
                    buf.filled().len(),
                    addr,
                    this.destination
                );
                return Poll::Ready(Ok(()));
            }
            buf.set_filled(filled);
        }
        // Yield before processing more unmatched replies.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl crate::async_stream::AsyncWriteMessage for UnconnectedUdpSocket {
    fn poll_write_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let destination = this.destination;
        let (socket, hop) = this.open_for_write()?;
        LimitedUdpHop::restore_if_exhausted(hop, socket, destination)?;
        ready!(socket.poll_send_to(cx, buf, destination))?;
        LimitedUdpHop::accepted(hop);
        Poll::Ready(Ok(()))
    }
}

impl crate::async_stream::AsyncFlushMessage for UnconnectedUdpSocket {
    fn poll_flush_message(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl crate::async_stream::AsyncShutdownMessage for UnconnectedUdpSocket {
    fn poll_shutdown_message(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let UdpSocketState::Deferred { reader, .. } = &mut this.socket {
            let reader = reader.take();
            this.socket = UdpSocketState::Closed;
            if let Some(reader) = reader {
                reader.wake();
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl crate::async_stream::AsyncPing for UnconnectedUdpSocket {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

#[cfg(any(target_os = "linux", windows))]
impl UnconnectedUdpSocket {
    fn copy(&mut self, bytes: &[u8], hop_limit: NonZeroU8) -> io::Result<UdpCopyOutcome> {
        let destination = self.destination;
        let ip = destination.ip().to_canonical();
        if ip.is_multicast() || ip == Ipv4Addr::BROADCAST {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "per-datagram hop limit is unsupported for multicast or limited broadcast",
            ));
        }
        let UdpSocketState::Open { socket, hop } = &mut self.socket else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        socket.try_io(tokio::io::Interest::WRITABLE, || {
            LimitedUdpHop::restore_if_exhausted(hop, socket, destination)?;
            udp_copy::send(socket, destination, bytes, hop_limit)
        })
    }
    fn accepted(&mut self) {
        if let UdpSocketState::Open { hop, .. } = &mut self.socket {
            LimitedUdpHop::accepted(hop)
        }
    }
    #[cfg(windows)]
    fn unusable(
        &mut self,
        cx: &mut Context<'_>,
        accepted: bool,
        error: io::Error,
    ) -> Poll<io::Result<()>> {
        if accepted {
            self.accepted();
        }
        self.socket = UdpSocketState::Closed;
        cx.waker().wake_by_ref();
        if accepted {
            log::debug!("UDP copy hop limit restoration failed after acceptance: {error}");
            Poll::Ready(Ok(()))
        } else {
            Poll::Ready(Err(error))
        }
    }
}
impl crate::async_stream::AsyncMessageStream for UnconnectedUdpSocket {
    #[cfg(any(target_os = "linux", windows))]
    fn poll_udp_copy_with_hop_limit(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
        hop_limit: NonZeroU8,
    ) -> Poll<io::Result<()>> {
        #[cfg(not(windows))]
        let _ = cx;
        match self.copy(bytes, hop_limit) {
            Ok(UdpCopyOutcome::Accepted) => {
                self.accepted();
                Poll::Ready(Ok(()))
            }
            #[cfg(windows)]
            Ok(UdpCopyOutcome::SocketUnusable { accepted, error }) => {
                self.unusable(cx, accepted, error)
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }
}
