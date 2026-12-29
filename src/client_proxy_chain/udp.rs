use super::*;
use crate::{
    outbound_selection::{AutoProfile, Resolution, SelectionRecord},
    resources::NetworkCheckpoint,
};
use std::io;

struct Confirmation<'a> {
    auto: &'a AutoProfile,
    checkpoint: NetworkCheckpoint,
    selection: SelectionRecord<'a>,
}
struct Plan<'a> {
    target: ResolvedLocation,
    strategy: Option<UdpProfiles>,
    confirmation: Option<Confirmation<'a>>,
}
type Stream = Box<dyn AsyncMessageStream>;

/// Keep the same path for resolving an IP-only reply and sending the datagram.
pub(crate) struct UdpSelection<'a> {
    path: std::borrow::Cow<'a, SelectedPath>,
    strategy: Option<UdpProfiles>,
}

impl UdpSelection<'_> {
    pub(crate) fn direct(&self) -> bool {
        self.path.is_direct_only()
    }

    pub(crate) fn family(&self) -> Option<DirectIpFamily> {
        self.path.initial.socket().direct_ip_family()
    }

    pub(crate) async fn reply_target(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
        info: &FlowInfo,
    ) -> io::Result<(Arc<dyn Resolver>, ResolvedLocation)> {
        let target = target::constrain_route(target, resolver, self.direct()).await?;
        let resolver = self.path.destination_dns(resolver);
        let target = self
            .path
            .datagram_target(&resolver, target, info.original.as_ref())
            .await?;
        Ok((resolver, target))
    }
}

impl ClientChainGroup {
    pub(crate) fn select_udp(&self, info: &FlowInfo) -> io::Result<UdpSelection<'_>> {
        let strategy = self.udp_profile()?;
        let path = self.select_group_path(Purpose::Udp, self.tracking().map(|_| info))?;
        Ok(UdpSelection { path, strategy })
    }

    pub(crate) async fn connect_udp_with_info(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
        info: FlowInfo,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        self.connect_selected_udp(resolver, target, info, None)
            .await
    }

    pub(crate) async fn connect_selected_udp(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
        info: FlowInfo,
        selected: Option<Box<UdpSelection<'_>>>,
    ) -> io::Result<Stream> {
        let mut info = info;
        let attempt = self.begin_dial(&mut info, "udp", &target);
        self.connect_prepared_udp(resolver, target, info, selected)
            .await
            .inspect_err(|error| attempt.fail(error.kind()))
    }

    async fn connect_prepared_udp(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: ResolvedLocation,
        info: FlowInfo,
        selected: Option<Box<UdpSelection<'_>>>,
    ) -> io::Result<Stream> {
        let UdpSelection { path, strategy } = match selected {
            Some(selection) => *selection,
            None => self.select_udp(&info)?,
        };
        let tracking = self.tracking();
        let plan = self
            .plan_udp(&path, resolver, Plan::new(target, strategy), &info)
            .await?;
        info.attempt.phase("dial");
        let stream = plan
            .dial(&path, resolver, &info, tracking.is_some())
            .await?;
        self.complete_udp(&path, plan, info, stream)
    }
    fn udp_profile(&self) -> io::Result<Option<UdpProfiles>> {
        self.anti_dpi
            .as_deref()
            .map(|profiles| {
                if profiles.is_required() && profiles.udp().is_none() {
                    self.record_required_failure();
                    return Err(required_profile_error());
                }
                profiles.udp().ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "the selected anti_dpi profile requires TCP",
                    )
                })
            })
            .transpose()
    }
    async fn plan_udp<'a>(
        &'a self,
        path: &SelectedPath,
        resolver: &Arc<dyn Resolver>,
        plan: Plan<'a>,
        info: &FlowInfo,
    ) -> io::Result<Plan<'a>> {
        let Some(auto) = self.anti_dpi_auto.as_deref() else {
            return Ok(plan);
        };
        let target = plan.target;
        let selected = Box::pin(auto.select_udp(
            target,
            Resolution {
                resolver: &path.destination_dns(resolver),
                family: self.direct_ip_family(),
            },
            info,
            |target, strategy| {
                path.connect_udp(resolver, target, Some(strategy), info.original.as_ref())
            },
        ))
        .await
        .inspect_err(|error| self.record_selection_error(error))?;
        Ok(Plan::selected(auto, selected))
    }
    fn complete_udp(
        &self,
        path: &SelectedPath,
        plan: Plan<'_>,
        mut info: FlowInfo,
        stream: Stream,
    ) -> io::Result<Stream> {
        let strategy = plan.strategy;
        let Some((description, context)) = self.tracking() else {
            return Ok(self.wrap_policy_udp(stream, strategy, None));
        };
        info.auto_selection = plan.confirmation.map(|c| c.selection.for_tracking());
        note_setup(&info, strategy);
        let mut guard = register_flow(
            (description, context),
            "udp",
            &plan.target,
            path.route_names(),
            info,
        );
        if context.registry.close_on_selection {
            bind_selectors(&mut guard, path.origins.iter().flatten());
        }
        let stream = crate::control::tracked_stream::TrackedMessageStream::new(stream, guard);
        Ok(self.wrap_policy_udp(Box::new(stream), strategy, Some(&context.registry)))
    }

    fn wrap_policy_udp(
        &self,
        stream: Box<dyn AsyncMessageStream>,
        strategy: Option<UdpProfiles>,
        registry: Option<&Arc<crate::control::flows::FlowRegistry>>,
    ) -> Box<dyn AsyncMessageStream> {
        let required = self.anti_dpi_auto.is_some()
            || self
                .anti_dpi
                .as_deref()
                .is_some_and(ProfileStrategies::is_required);
        if required && let Some(strategy) = strategy {
            return crate::anti_dpi::wrap_required_udp(stream, strategy, registry);
        }
        crate::anti_dpi::wrap_udp(stream, strategy, registry)
    }
}
impl Plan<'_> {
    fn new(target: ResolvedLocation, strategy: Option<UdpProfiles>) -> Self {
        Self {
            target,
            strategy,
            confirmation: None,
        }
    }
    async fn dial(
        &self,
        path: &SelectedPath,
        resolver: &Arc<dyn Resolver>,
        info: &FlowInfo,
        tracking: bool,
    ) -> io::Result<Stream> {
        let noted = tracking
            .then(|| connection_notes::resolver(resolver, info.notes.as_ref(), Phase::Dial));
        let resolver = noted.as_ref().unwrap_or(resolver);
        let dial = path.with_route_activity(path.connect_udp(
            resolver,
            self.target.clone(),
            self.strategy,
            info.original.as_ref(),
        ));
        match &self.confirmation {
            Some(c) => Box::pin(c.auto.connect_current(c.checkpoint, dial)).await,
            None => dial.await,
        }
    }
}
fn note_setup(info: &FlowInfo, strategy: Option<UdpProfiles>) {
    if let Some(notes) = &info.notes {
        let event = if strategy.is_some_and(defers_udp_socket) {
            "outbound prepared"
        } else {
            "outbound ready"
        };
        notes.event(Phase::Setup, format_args!("{event}"));
    }
}

impl<'a> Plan<'a> {
    fn selected(
        auto: &'a AutoProfile,
        selected: crate::outbound_selection::SelectedProfile<'a, UdpProfiles>,
    ) -> Self {
        let confirmation = Confirmation {
            auto,
            checkpoint: selected.checkpoint,
            selection: selected.selection,
        };
        Self {
            target: selected.target,
            strategy: Some(selected.strategy),
            confirmation: Some(confirmation),
        }
    }
}
