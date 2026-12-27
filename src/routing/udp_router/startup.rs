use super::*;
use crate::routing::ingress::DatagramTarget;
use blazecore_domain::datagram_association::BlockCache;
impl UdpRouter<'_> {
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux"))
    ))]
    pub(super) fn refresh_policy(&mut self) {
        let Some(next) = self.policy.live.as_ref().and_then(|route| route.current()) else {
            return;
        };
        if Arc::ptr_eq(&next.selector, &self.policy.selector) {
            return;
        }
        // Keep established destinations. Pending opens and blocked decisions
        // were evaluated by the previous selector and cannot be reused.
        self.policy.selector = next.selector;
        self.policy.resolver = next.resolver;
        self.blocked.clear();
        self.startup.pending.clear();
        match &mut self.session_lookup {
            SessionLookup::ByDestination(map) => {
                map.retain(|_, state| !matches!(state, KeyState::Pending))
            }
            SessionLookup::BySessionId(map) => {
                map.retain(|_, state| !matches!(state, KeyState::Pending))
            }
        }
    }

    pub(super) fn has_new_session_capacity(&self) -> bool {
        datagram_association::has_create_capacity(
            self.sessions.len(),
            self.startup.pending.len(),
            || self.resources.limits().max_udp_destinations,
        )
    }

    fn pending_index(&self, packet: &InboundPacket) -> Option<usize> {
        self.startup
            .pending
            .iter()
            .position(|pending| match &pending.lookup_key {
                LookupKey::Destination(destination) => *destination == packet.destination,
                LookupKey::SessionId(id) => *id == packet.session_id,
            })
    }
    pub(super) fn retain_pending_packet(&mut self, packet: &InboundPacket, data: &[u8]) {
        let Some(index) = self.pending_index(packet) else {
            return;
        };
        let retained = self.startup.pending[index].packets.len();
        match datagram_association::retain_pending(retained, data.len(), &mut self.startup_budget())
        {
            Ok(reservation) => {
                let saved = self.copy_startup_packet(data, reservation);
                let pending = &mut self.startup.pending[index];
                pending.packets.push(saved);
                if pending.destination == packet.destination {
                    quic_startup::observe(&mut pending.quic, data, pending.packets.len());
                }
            }
            Err(StartupPressure::AssociationQueueFull) => self.startup.queue_drops += 1,
            Err(_) => {}
        }
    }

    /// Poll pending session creates
    #[inline]
    pub(super) fn poll_pending_creates(&mut self, cx: &mut Context<'_>) -> bool {
        let mut made_progress = false;

        // Iterate backwards so swap_remove doesn't invalidate indices
        for i in (0..self.startup.pending.len()).rev() {
            made_progress |= self.poll_pending_create(cx, i);
        }

        made_progress
    }

    #[inline]
    pub(super) fn poll_pending_create(&mut self, cx: &mut Context<'_>, i: usize) -> bool {
        let pending = &mut self.startup.pending[i];
        let result = pending.future.as_mut().poll(cx);
        quic_startup::discard_closed(&mut pending.quic);
        let Poll::Ready(result) = result else {
            return false;
        };
        let pending = self.startup.pending.swap_remove(i);

        match result {
            Ok(connected) => {
                self.activate(cx, pending, connected);
                true
            }
            Err(error) => {
                self.fail_pending_create(pending, &error);
                false
            }
        }
    }

    fn activate(
        &mut self,
        cx: &mut Context<'_>,
        pending: PendingSessionCreate,
        connected: SessionCreateResult,
    ) {
        let id = self.next_session_id;
        self.next_session_id += 1;
        self.session_lookup.activate(&pending.lookup_key, id);
        let (mut session, route) = self.connected(id, pending, connected);
        session.expiry_key = Some(
            self.lifecycle
                .expiry
                .insert(id, Duration::from_secs(SESSION_TIMEOUT_SECS)),
        );
        // Creation can finish after this poll's cancellation sweep.
        let cancelled = session
            .cancelled
            .as_mut()
            .is_some_and(|cancelled| cancelled.as_mut().poll(cx).is_ready());
        let resolution = route.resolve(SetupCompletion::Connected { cancelled });
        self.sessions.insert(id, session);
        if resolution == SetupResolution::ActivateThenCancel {
            self.retire_session(id, SessionEnd::Cancelled);
        }
    }

    fn connected(
        &mut self,
        id: SessionKey,
        pending: PendingSessionCreate,
        connected: SessionCreateResult,
    ) -> (RoutingSession, PendingRoute) {
        let SessionCreateResult {
            remote,
            permit,
            reply_identity,
        } = connected;
        debug!(
            "Session created for {} (resolved to {})",
            pending.destination, reply_identity
        );
        let mut session = RoutingSession::new(
            pending.destination,
            pending.session_id,
            reply_identity,
            pending.lookup_key,
            remote,
        );
        session.permit = Some(permit);
        session.in_remote_write_queue = pending.packets.len();
        self.enqueue_startup(id, pending.packets);
        (session, pending.route)
    }
    fn enqueue_startup(&mut self, id: SessionKey, packets: Vec<StartupPacket>) {
        for packet in packets {
            self.outgoing.writes.push_back(PendingWrite {
                id,
                len: packet.data.len(),
                buf: PendingWriteBuffer::Startup(packet),
            });
        }
    }
    fn fail_pending_create(&mut self, pending: PendingSessionCreate, error: &io::Error) {
        let PendingSessionCreate {
            destination,
            lookup_key,
            route,
            ..
        } = pending;
        let failure = if crate::routing::ingress::is_policy_block(error) {
            debug!("Blocked UDP session for {destination}: {error}");
            SetupFailure::PolicyBlock
        } else {
            warn!("Failed to create session for {destination}: {error}");
            SetupFailure::Other
        };
        if route.resolve(SetupCompletion::Failed(failure))
            == (SetupResolution::Discard { cache_block: true })
        {
            self.blocked.put(destination, ());
        }
        self.session_lookup.remove(&lookup_key);
    }

    fn admit(
        &mut self,
        cache: BlockCache,
        destination: &NetLocation,
        bytes: usize,
    ) -> Option<StartAdmission<BudgetPermit>> {
        let mut budget = RouterStartupBudget {
            resources: &self.resources,
            slots: &self.startup.slots,
            bytes: &self.startup.bytes,
        };
        datagram_association::admit_start(
            cache,
            || self.blocked.get(destination).is_some(),
            bytes,
            &mut budget,
        )
        .ok()
    }

    fn prepare(&self, packet: &InboundPacket, data: &[u8]) -> Option<(DatagramTarget, BlockCache)> {
        let datagrams = DatagramCapability::new(&self.policy.selector, &self.policy.resolver);
        let prepared = match datagrams.prepare_association(packet.destination.clone(), data) {
            Ok(target) => target,
            Err(error) => {
                debug!(
                    "Cannot prepare UDP destination {}: {error}",
                    packet.destination
                );
                return None;
            }
        };
        let cache = datagrams.block_cache(&prepared);
        Some((prepared, cache))
    }

    pub(super) fn start_session_creation(
        &mut self,
        cx: &mut Context<'_>,
        packet: InboundPacket,
        data: &[u8],
    ) {
        let Some((prepared, cache)) = self.prepare(&packet, data) else {
            return;
        };
        let Some(admission) = self.admit(cache, &packet.destination, data.len()) else {
            return;
        };
        let pending = self.pending(packet, data, prepared, admission);
        let index = self.startup.pending.len();
        self.startup.pending.push(pending);
        let _ = self.poll_pending_create(cx, index);
    }

    fn pending(
        &mut self,
        packet: InboundPacket,
        data: &[u8],
        mut prepared: DatagramTarget,
        admission: StartAdmission<BudgetPermit>,
    ) -> PendingSessionCreate {
        let lookup_key = self.session_lookup.reserve(&packet);
        let saved = self.copy_startup_packet(data, admission.packet);
        let (quic, hostname) = quic_startup::start(&mut prepared).unzip();
        let future = self.connect(prepared, hostname, admission.stream);
        debug!("Creating session for {}", packet.destination);
        PendingSessionCreate {
            route: admission.route,
            lookup_key,
            destination: packet.destination,
            session_id: packet.session_id,
            packets: vec![saved],
            quic,
            future,
        }
    }

    fn connect(
        &self,
        mut prepared: DatagramTarget,
        hostname: Option<quic_startup::HostnameReceiver>,
        permit: BudgetPermit,
    ) -> SessionCreateFuture {
        let selector = Arc::clone(&self.policy.selector);
        let resolver = Arc::clone(&self.policy.resolver);
        let require_ip_reply =
            !selector.fake_dns_enabled() || !self.server.supports_hostname_source();

        let source = self.server.peer_addr();
        with_timeout(async move {
            if let Some(hostname) = hostname {
                quic_startup::apply_hostname(&mut prepared, hostname).await;
            }
            let setup = DatagramCapability::new(&selector, &resolver)
                .connect(prepared, require_ip_reply, source)
                .await?;
            Ok(SessionCreateResult {
                permit,
                remote: setup.stream,
                reply_identity: setup.reply_identity,
            })
        })
    }

    fn startup_budget(&self) -> RouterStartupBudget<'_> {
        RouterStartupBudget {
            resources: &self.resources,
            slots: &self.startup.slots,
            bytes: &self.startup.bytes,
        }
    }

    fn copy_startup_packet(
        &mut self,
        data: &[u8],
        StartupReservation { slot, bytes }: StartupReservation<BudgetPermit>,
    ) -> StartupPacket {
        self.startup.admitted += 1;
        StartupPacket {
            data: data.into(),
            _bytes: bytes,
            _slot: slot,
        }
    }

    #[cfg(test)]
    pub(super) fn retain_startup_packet(&mut self, data: &[u8]) -> Option<StartupPacket> {
        let reservation =
            datagram_association::reserve_packet(data.len(), &mut self.startup_budget()).ok()?;
        Some(self.copy_startup_packet(data, reservation))
    }
}
fn with_timeout(
    future: impl Future<Output = io::Result<SessionCreateResult>> + Send + 'static,
) -> SessionCreateFuture {
    Box::pin(async move {
        tokio::time::timeout(SESSION_SETUP_TIMEOUT, future)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDP session setup timed out"))?
    })
}
