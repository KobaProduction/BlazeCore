use super::*;
impl std::fmt::Debug for ClientChainGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientChainGroup")
            .field("chains_count", &self.chains.len())
            .field("udp_chain_indices", &self.plan.udp_indices())
            .finish()
    }
}

impl ClientChainGroup {
    pub(super) fn begin_dial(
        &self,
        info: &mut FlowInfo,
        network: &'static str,
        target: &ResolvedLocation,
    ) -> crate::control::flows::attempt::Attempt {
        use crate::control::flows::attempt::Attempt;
        if !info.attempt.active()
            && let Some((_, flow)) = self.tracking()
        {
            info.attempt = Attempt::start(flow, network, target.location());
            info.attempt.routed(target, info.sniff_host.as_deref());
        }
        info.attempt.phase("selection");
        info.attempt.clone()
    }

    pub(crate) fn tracking(&self) -> Option<(&RuleDescription, &FlowContext)> {
        let description = self.description.as_deref()?;
        Some((description, description.context.as_deref()?))
    }

    pub(crate) fn with_description(mut self, description: Option<Arc<RuleDescription>>) -> Self {
        self.description = description;
        self
    }

    pub(crate) fn with_anti_dpi(mut self, profiles: Option<ProfileStrategies>) -> Self {
        self.anti_dpi = profiles.map(Box::new);
        self
    }

    pub(crate) fn with_anti_dpi_auto(
        mut self,
        auto: Option<crate::outbound_selection::AutoProfile>,
    ) -> Self {
        self.anti_dpi_auto = auto.map(Box::new);
        self
    }

    pub(super) fn record_required_failure(&self) {
        if let Some((_, context)) = self.tracking() {
            context.registry.record_required_failure();
        }
    }

    pub(super) fn record_selection_error(&self, error: &std::io::Error) {
        use std::io::ErrorKind;
        if matches!(
            error.kind(),
            ErrorKind::PermissionDenied | ErrorKind::NotConnected | ErrorKind::Unsupported
        ) {
            self.record_required_failure();
        }
    }

    pub(crate) fn needs_tcp_inspection(&self) -> bool {
        self.anti_dpi_auto
            .as_deref()
            .is_some_and(|auto| auto.transport().is_https())
            || self
                .anti_dpi
                .as_deref()
                .is_some_and(ProfileStrategies::needs_tcp_inspection)
    }

    pub(crate) fn tcp_inspection_settings(&self) -> Option<TcpInspectionSettings> {
        if self
            .anti_dpi_auto
            .as_deref()
            .is_some_and(|auto| auto.transport().is_https())
        {
            return Some(TcpInspectionSettings {
                timeout: Default::default(),
                limit: Default::default(),
                reject_before_dial: true,
            });
        }
        self.anti_dpi.as_deref()?.tcp_inspection_settings()
    }

    pub(crate) fn auto_quic_target(&self) -> Option<(&NetLocation, crate::sniff::QuicVersion)> {
        self.anti_dpi_auto.as_deref()?.quic_target()
    }

    fn rejecting_udp_protocols(&self) -> Option<UdpProtocolProfiles> {
        let UdpProfiles::ByProtocol(protocols) = self.anti_dpi.as_deref()?.udp()? else {
            return None;
        };
        protocols.can_reject().then_some(protocols)
    }

    pub(crate) fn can_reject_buffered_udp(&self) -> bool {
        self.rejecting_udp_protocols().is_some()
    }

    pub(crate) fn reject_buffered_udp(
        &self,
        first: UdpFirstProtocol,
    ) -> Option<Box<dyn AsyncMessageStream>> {
        crate::anti_dpi::reject_buffered_udp(
            self.rejecting_udp_protocols()?,
            first,
            self.tracking()
                .map(|(_, context)| context.registry.as_ref()),
        )
    }

    pub fn new(chains: Vec<ClientProxyChain>) -> Self {
        let plan = GroupPlan::new(chains.iter().map(|chain| ChainCapabilities {
            udp: chain.supports_udp(),
            direct_only: chain.is_direct_only(),
            may_direct: chain.may_connect_directly(),
        }))
        .expect("ClientChainGroup must have at least one chain");

        Self {
            description: None,
            anti_dpi: None,
            anti_dpi_auto: None,
            chains,
            next_tcp_index: AtomicU32::new(0),
            plan,
            next_udp_index: AtomicU32::new(0),
        }
    }

    #[cfg(test)]
    pub fn supports_udp(&self) -> bool {
        !self.plan.udp_indices().is_empty()
    }

    /// Returns true if all chains are direct-only.
    pub fn is_direct_only(&self) -> bool {
        self.plan.direct_only()
    }

    fn fixed_direct_path(&self) -> Option<&SelectedPath> {
        let [
            ClientProxyChain {
                plan: ChainPlan::Fixed(path),
            },
        ] = self.chains.as_slice()
        else {
            return None;
        };
        path.is_direct_only().then_some(path)
    }

    pub(crate) fn direct_ip_family(&self) -> Option<DirectIpFamily> {
        let InitialHopEntry::Direct(socket) = self.fixed_direct_path()?.initial.as_ref() else {
            return None;
        };
        socket.direct_ip_family()
    }

    pub(crate) fn fixed_direct_udp(&self) -> bool {
        self.fixed_direct_path().is_some()
    }

    #[cfg(test)]
    pub(crate) async fn direct_udp_target(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> std::io::Result<ResolvedLocation> {
        let Some(path) = self.fixed_direct_path() else {
            return Ok(target);
        };
        path.datagram_target(resolver, target, None).await
    }

    pub(crate) fn may_connect_directly(&self) -> bool {
        self.plan.may_direct()
    }

    pub(super) fn select_group_path(
        &self,
        purpose: Purpose,
        info: Option<&FlowInfo>,
    ) -> std::io::Result<std::borrow::Cow<'_, SelectedPath>> {
        let mut cursors = GroupCursors {
            tcp: &self.next_tcp_index,
            udp: &self.next_udp_index,
        };
        let mut paths = GroupPaths {
            chains: &self.chains,
            interface_only: matches!(purpose, Purpose::DnsDirectInterface),
            info,
        };
        blazecore_application::group_selection::select(
            &self.plan,
            purpose,
            &mut cursors,
            &mut paths,
        )
        .map_err(group_selection_error)
    }

    /// Selects the interface for a new direct UDP/QUIC DNS socket.
    pub fn select_bind_interface(&self) -> std::io::Result<Option<String>> {
        if self.anti_dpi_auto.is_some() {
            return Err(auto_requires_tls());
        }
        let path = self.select_group_path(Purpose::DnsDirectInterface, None)?;
        let InitialHopEntry::Direct(socket) = path.initial.as_ref() else {
            unreachable!("direct-only chain checked above")
        };
        Ok(socket.bind_interface().map(str::to_owned))
    }
}

struct GroupCursors<'a> {
    tcp: &'a AtomicU32,
    udp: &'a AtomicU32,
}
impl blazecore_application::group_selection::CursorEffects for GroupCursors<'_> {
    fn next(&mut self, cursor: Cursor) -> u32 {
        let counter = match cursor {
            Cursor::Tcp => self.tcp,
            Cursor::Udp => self.udp,
        };
        counter.fetch_add(1, Ordering::Relaxed)
    }
}
struct GroupPaths<'chains, 'info> {
    chains: &'chains [ClientProxyChain],
    interface_only: bool,
    info: Option<&'info FlowInfo>,
}
impl<'chains> blazecore_application::group_selection::PathEffects for GroupPaths<'chains, '_> {
    type Path = std::borrow::Cow<'chains, SelectedPath>;
    type Error = std::io::Error;
    fn select(&mut self, index: usize, require_udp: bool) -> std::io::Result<Self::Path> {
        if let Some(notes) = self.info.and_then(|info| info.notes.as_ref()) {
            notes.event(Phase::Dial, format_args!("begin outbound setup"));
        }
        let chain = &self.chains[index];
        let path = match &chain.plan {
            ChainPlan::Composed(tree) if self.interface_only => {
                std::borrow::Cow::Owned(tree.choose(require_udp, None)?)
            }
            _ => chain.select(require_udp)?,
        };
        if let Some(info) = self.info {
            info.attempt.path(|| path.route_names());
        }
        Ok(path)
    }
    fn touch_automatic(&mut self, path: &Self::Path) {
        path.touch_automatic(false);
    }
}
fn group_selection_error(
    error: blazecore_application::group_selection::SelectionError<std::io::Error>,
) -> std::io::Error {
    use blazecore_application::group_selection::SelectionError;
    let message = match error {
        SelectionError::Path(error) => return error,
        SelectionError::Group(GroupError::UnsupportedUdp) => "No chains in group support UDP",
        SelectionError::Group(GroupError::DnsRequiresDirect) => "UDP DNS requires a direct chain",
        SelectionError::Group(GroupError::Empty) => unreachable!("group plans are nonempty"),
    };
    std::io::Error::new(std::io::ErrorKind::Unsupported, message)
}
