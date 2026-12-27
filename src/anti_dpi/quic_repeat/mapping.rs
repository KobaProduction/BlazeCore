use super::*;

enum MappedFirst {
    Quic,
    QuicReorder(QuicReorderBudget),
    DtlsFlight(DtlsRepeatBudget),
    OneShot {
        strategy: DatagramStrategy,
        eligible: bool,
    },
    Pass,
    Reject,
}

#[derive(Clone, Copy)]
pub(crate) enum UdpFirstProtocol {
    Quic,
    Discord,
    Stun { binding: bool },
    Wireguard { initiation: bool },
    Dtls { client_hello: bool },
    Unrecognized,
}

impl UdpFirstProtocol {
    pub(crate) fn detect(bytes: &[u8]) -> Self {
        if discord_ip_discovery_request(bytes) {
            Self::Discord
        } else if quic_initial_envelope(bytes) {
            Self::Quic
        } else if let Some(binding) = stun_repeat_eligibility(bytes) {
            Self::Stun { binding }
        } else if wireguard_control(bytes) {
            Self::Wireguard {
                initiation: wireguard_initiation(bytes),
            }
        } else if let Some(client_hello) = dtls_repeat_eligibility(bytes) {
            Self::Dtls { client_hello }
        } else {
            Self::Unrecognized
        }
    }
}

impl MappedFirst {
    fn classify(profiles: UdpProtocolProfiles, first: UdpFirstProtocol) -> Self {
        let (branch, eligible) = match first {
            UdpFirstProtocol::Quic => (profiles.quic_branch(), true),
            UdpFirstProtocol::Discord => (profiles.discord_branch(), true),
            UdpFirstProtocol::Stun { binding } => (profiles.stun_branch(), binding),
            UdpFirstProtocol::Wireguard { initiation } => (profiles.wireguard_branch(), initiation),
            UdpFirstProtocol::Dtls { client_hello } => (profiles.dtls_branch(), client_hello),
            UdpFirstProtocol::Unrecognized => (None, false),
        };
        match branch {
            Some(ProtocolBranch::Profile(strategy)) => Self::profile(strategy, eligible),
            Some(ProtocolBranch::Pass) => Self::Pass,
            Some(ProtocolBranch::Reject) => Self::Reject,
            None => match profiles.unmatched() {
                UnmatchedProtocol::Pass => Self::Pass,
                UnmatchedProtocol::Reject => Self::Reject,
            },
        }
    }
    fn profile(strategy: DatagramStrategy, eligible: bool) -> Self {
        match strategy {
            DatagramStrategy::QuicInitialReorder(budget) => Self::QuicReorder(budget),
            DatagramStrategy::QuicInitialRepeat(_) => Self::Quic,
            DatagramStrategy::DtlsClientHelloRepeat(budget) if budget.tracks_flight() => {
                Self::DtlsFlight(budget)
            }
            _ => Self::OneShot { strategy, eligible },
        }
    }
    fn stamp(&self) -> bool {
        match *self {
            MappedFirst::Quic => true,
            MappedFirst::OneShot { strategy, eligible } => {
                eligible
                    && strategy
                        .one_shot_budget()
                        .and_then(|budget| budget.effective_window_ms())
                        .is_some()
            }
            _ => false,
        }
    }
}
pub(super) fn mapped_strategy(profiles: UdpProtocolProfiles) -> DatagramStrategy {
    profiles
        .quic()
        .or_else(|| profiles.discord())
        .or_else(|| profiles.stun())
        .or_else(|| profiles.wireguard())
        .or_else(|| profiles.dtls())
        .expect("UDP protocol profiles always contain at least one profile")
}

pub(crate) fn reject_buffered_udp(
    profiles: UdpProtocolProfiles,
    first: UdpFirstProtocol,
    registry: Option<&FlowRegistry>,
) -> Option<Box<dyn AsyncMessageStream>> {
    if !matches!(MappedFirst::classify(profiles, first), MappedFirst::Reject) {
        return None;
    }
    if let Some(registry) = registry {
        registry.record_anti_dpi_udp_reject();
    }
    Some(Box::new(QuicInitialRepeat {
        inner: None,
        window: RepeatWindow::Closed,
        remaining_repeat_payload_bytes: None,
        strategy: mapped_strategy(profiles),
        protocols: None,
        initial_reader: None,
        paced: None,
        pacing_closed: false,
    }))
}
impl QuicInitialRepeat {
    pub(super) fn poll_mapped_first(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        protocols: UdpProtocolProfiles,
    ) -> Poll<io::Result<()>> {
        let first = MappedFirst::classify(protocols, UdpFirstProtocol::detect(bytes));
        if matches!(first, MappedFirst::Reject) {
            self.reject_mapped();
            return Poll::Ready(Ok(()));
        }
        if self.inner.is_none() {
            return Poll::Ready(Ok(()));
        }
        if matches!(
            first,
            MappedFirst::QuicReorder(_) | MappedFirst::DtlsFlight(_)
        ) {
            return self.poll_mapped_flight(cx, bytes, first, protocols.can_reject());
        }
        let accepted_at = ready!(self.poll_mapped_write(cx, bytes, first.stamp(), protocols))?;
        self.mapped_written(cx, bytes, first, accepted_at);
        Poll::Ready(Ok(()))
    }
    fn reject_mapped(&mut self) {
        // A write error could retire the destination and let the next datagram reclassify it.
        if let Some(registry) = self
            .take_reject_registry()
            .and_then(|registry| registry.upgrade())
        {
            registry.record_anti_dpi_udp_reject();
        }
        self.protocols = None;
        self.initial_reader = None;
        self.paced = None;
        self.window = RepeatWindow::Closed;
        drop(self.inner.take());
    }
    fn poll_mapped_write(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        stamp: bool,
        protocols: UdpProtocolProfiles,
    ) -> Poll<io::Result<Option<Instant>>> {
        match ready!(self.poll_original_write(cx, bytes, stamp)) {
            Ok(accepted_at) => Poll::Ready(Ok(accepted_at)),
            Err(error) if protocols.can_reject() => {
                self.fail_initial_write();
                Poll::Ready(Err(crate::async_stream::terminal_datagram_write(error)))
            }
            Err(error) => Poll::Ready(Err(error)),
        }
    }
    fn mapped_written(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        first: MappedFirst,
        accepted_at: Option<Instant>,
    ) {
        self.confirm_mapping();
        match first {
            MappedFirst::Quic => self.select_quic(cx, bytes, accepted_at),
            MappedFirst::OneShot { strategy, eligible } => {
                self.select_one_shot(strategy, eligible);
                self.emit_one_shot(cx, bytes, accepted_at, eligible);
            }
            MappedFirst::Pass => {
                self.window = RepeatWindow::Closed;
                self.paced = None;
            }
            MappedFirst::Reject => unreachable!("rejected before writing the original"),
            MappedFirst::QuicReorder(_) | MappedFirst::DtlsFlight(_) => {
                unreachable!("the flight adapter owns the original write")
            }
        }
    }

    fn confirm_mapping(&mut self) {
        drop(self.take_reject_registry());
        self.protocols = None;
        if let Some(reader) = self.initial_reader.take() {
            reader.wake();
        }
    }
    fn select_quic(&mut self, cx: &mut Context<'_>, bytes: &[u8], accepted_at: Option<Instant>) {
        self.enable_selected_pacing();
        self.note(NoteEvent::Selected);
        if let Some(deadline) = self.observe_sent(cx, bytes, accepted_at) {
            self.emit_copies(cx, bytes, accepted_at, Some(deadline));
        }
    }
    fn select_one_shot(&mut self, strategy: DatagramStrategy, eligible: bool) {
        self.window = RepeatWindow::Closed;
        self.strategy = strategy;
        self.note(NoteEvent::Selected);
        if eligible {
            self.enable_selected_pacing();
        }
    }
    fn poll_mapped_flight(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        first: MappedFirst,
        strict: bool,
    ) -> Poll<io::Result<()>> {
        let inner = self.inner.take().expect("mapped stream has an outbound");
        self.window = RepeatWindow::Closed;
        self.protocols = None;
        self.inner = Some(match first {
            MappedFirst::QuicReorder(budget) => Box::new(
                QuicInitialReorder::with_first_write_policy(inner, budget, strict),
            ),
            MappedFirst::DtlsFlight(budget) => {
                Box::new(DtlsFlightRepeat::new(inner, budget, strict))
            }
            _ => unreachable!("expected a flight adapter"),
        });
        if let Some(reader) = self.initial_reader.take() {
            reader.wake();
        }
        self.poll_original_write(cx, bytes, false).map_ok(|_| ())
    }

    fn take_reject_registry(&mut self) -> Option<Weak<FlowRegistry>> {
        match &mut self.window {
            RepeatWindow::First(registry) => registry.take(),
            _ => None,
        }
    }

    fn fail_initial_write(&mut self) {
        self.window = RepeatWindow::FirstWriteFailed;
        self.protocols = None;
        self.paced = None;
        drop(self.inner.take());
        if let Some(reader) = self.initial_reader.take() {
            reader.wake();
        }
    }
}
