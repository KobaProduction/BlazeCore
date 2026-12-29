use super::*;
use crate::{
    async_stream::AsyncStream,
    outbound_selection::{AutoProfile, Resolution, SelectedProfile},
};
use std::io;

struct Request<'a> {
    path: &'a SelectedPath,
    target: ResolvedLocation,
    resolver: &'a Arc<dyn Resolver>,
    info: FlowInfo,
}

impl ClientChainGroup {
    pub async fn connect_tcp(
        &self,
        remote_location: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
    ) -> std::io::Result<TcpClientSetupResult> {
        self.connect_tcp_with_info(remote_location, resolver, Default::default(), None)
            .await
            .map(|connected| connected.setup)
    }

    pub(crate) async fn connect_tcp_with_info(
        &self,
        remote_location: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
        info: FlowInfo,
        prefix: Option<TcpPrefix<'_>>,
    ) -> std::io::Result<ConnectedTcp> {
        let mut info = info;
        let attempt = self.begin_dial(&mut info, "tcp", &remote_location);
        self.connect_prepared_tcp(remote_location, resolver, info, prefix)
            .await
            .inspect_err(|error| attempt.fail(error.kind()))
    }

    async fn connect_prepared_tcp(
        &self,
        remote_location: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
        info: FlowInfo,
        prefix: Option<TcpPrefix<'_>>,
    ) -> io::Result<ConnectedTcp> {
        let path = self.select_tcp_path(&info)?;
        if let Some(auto) = self.anti_dpi_auto.as_deref() {
            let request = Request {
                path: &path,
                target: remote_location,
                resolver: &path.destination_dns(resolver),
                info,
            };
            return self.connect_auto(auto, request, prefix).await;
        }
        let (strategy, prepared) = self.prepare(prefix, path.is_direct_only())?;
        let dialed = self
            .dial_tcp_path(&path, remote_location, resolver, info)
            .await?;
        Ok(dialed.finish_with_bound_addr(strategy, prepared))
    }
    fn prepare(
        &self,
        prefix: Option<TcpPrefix<'_>>,
        direct: bool,
    ) -> io::Result<(Option<Strategy>, PreparedSplits)> {
        let length = prefix.as_ref().map_or(0, |p| p.bytes.len());
        let protocol = prefix.as_ref().and_then(|prefix| prefix.protocol);
        let strategy = select_tcp_profile(self.anti_dpi.as_deref(), protocol, |reason| {
            if let Some((_, context)) = self.tracking() {
                context.registry.record_anti_dpi_tcp_reject(reason);
            }
        })?;
        let prepared = strategy.map_or_else(PreparedSplits::default, |strategy| {
            crate::anti_dpi::prepare_tcp_splits(*strategy, prefix, direct)
        });
        require_preparation(self.anti_dpi.as_deref(), strategy, prepared, length)
            .inspect_err(|_| self.record_required_failure())?;
        Ok((strategy.copied(), prepared))
    }
    async fn connect_auto(
        &self,
        auto: &AutoProfile,
        request: Request<'_>,
        prefix: Option<TcpPrefix<'_>>,
    ) -> io::Result<ConnectedTcp> {
        let prefix = self.validate_prefix(auto, prefix)?;
        let selected = self
            .select_auto_tcp(auto, &request)
            .await
            .inspect_err(|error| self.record_selection_error(error))?;
        let prepared = crate::anti_dpi::prepare_auto_tcp(*selected.strategy, prefix)
            .inspect_err(|_| self.record_required_failure())?;
        let dial = self.dial_tcp_path(
            request.path,
            selected.target,
            request.resolver,
            request.info,
        );
        let mut dialed = auto.connect_current(selected.checkpoint, dial).await?;
        if let Some(registration) = dialed.registration.as_mut() {
            registration.info.auto_selection = Some(selected.selection.for_tracking());
        }
        Ok(dialed.finish_with_bound_addr(Some(*selected.strategy), prepared))
    }
    fn validate_prefix<'a>(
        &self,
        auto: &AutoProfile,
        prefix: Option<TcpPrefix<'a>>,
    ) -> io::Result<TcpPrefix<'a>> {
        let prefix = prefix
            .ok_or_else(auto_requires_tls)
            .inspect_err(|_| self.record_required_failure())?;
        auto.check_client_hello(&prefix)
            .inspect_err(|_| self.record_required_failure())?;
        Ok(prefix)
    }

    pub(crate) async fn dial_tcp(
        &self,
        remote_location: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
        info: FlowInfo,
    ) -> std::io::Result<DialedTcp<'_>> {
        if self.anti_dpi_auto.is_some() {
            return Err(auto_requires_tls());
        }
        let path = self.select_tcp_path(&info)?;
        self.dial_tcp_path(&path, remote_location, resolver, info)
            .await
    }

    async fn select_auto_tcp<'a>(
        &self,
        auto: &'a AutoProfile,
        request: &Request<'_>,
    ) -> io::Result<SelectedProfile<'a, &'a Strategy>> {
        auto.select_tcp(
            request.target.clone(),
            Resolution {
                resolver: request.resolver,
                family: self.direct_ip_family(),
            },
            request.info.notes.as_deref(),
            |target| request.path.connect_tcp(target, request.resolver),
        )
        .await
    }
    fn select_tcp_path(
        &self,
        info: &FlowInfo,
    ) -> std::io::Result<std::borrow::Cow<'_, SelectedPath>> {
        if self
            .anti_dpi
            .as_deref()
            .is_some_and(|profiles| !profiles.supports_tcp())
        {
            if self
                .anti_dpi
                .as_deref()
                .is_some_and(ProfileStrategies::is_required)
            {
                self.record_required_failure();
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "the selected anti_dpi profile requires UDP",
            ));
        }
        self.select_group_path(Purpose::Tcp, self.tracking().map(|_| info))
    }

    async fn dial_tcp_path(
        &self,
        path: &SelectedPath,
        remote_location: ResolvedLocation,
        resolver: &Arc<dyn Resolver>,
        info: FlowInfo,
    ) -> std::io::Result<DialedTcp<'_>> {
        info.attempt.phase("dial");
        let tracking = self.tracking();
        let noted = tracking
            .map(|_| connection_notes::resolver(resolver, info.notes.as_ref(), Phase::Dial));
        let resolver = noted.as_ref().unwrap_or(resolver);
        let registration = tracking
            .map(|tracking| TcpRegistration::new(tracking, path, remote_location.clone(), info));
        let result = path
            .with_route_activity(path.connect_tcp(remote_location, resolver))
            .await?;
        Ok(DialedTcp {
            result,
            registration,
            profiles: self.anti_dpi.as_deref(),
            direct: path.is_direct_only(),
        })
    }
}
pub(crate) struct ConnectedTcp {
    pub setup: TcpClientSetupResult,
    pub direct_bound_addr: Option<std::net::SocketAddr>,
}

pub(crate) struct DialedTcp<'a> {
    result: TcpClientSetupResult,
    registration: Option<TcpRegistration<'a>>,
    profiles: Option<&'a ProfileStrategies>,
    direct: bool,
}

struct TcpRegistration<'a> {
    description: &'a RuleDescription,
    context: &'a FlowContext,
    remote_location: ResolvedLocation,
    names: Vec<String>,
    origins: Vec<MemberOrigin>,
    info: FlowInfo,
}

pub(super) fn required_profile_error() -> std::io::Error {
    log::warn!("required anti_dpi strategy cannot process the initial payload");
    std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "required anti_dpi strategy cannot process the initial payload",
    )
}

fn require_preparation(
    profiles: Option<&ProfileStrategies>,
    strategy: Option<&Strategy>,
    prepared: PreparedSplits,
    length: usize,
) -> std::io::Result<()> {
    if profiles.is_some_and(ProfileStrategies::is_required)
        && !strategy.is_some_and(|s| length > 0 && prepared.applies_to_client_hello(*s, length))
    {
        return Err(required_profile_error());
    }
    Ok(())
}

fn select_tcp_profile(
    profiles: Option<&ProfileStrategies>,
    protocol: Option<TcpProtocol>,
    record_reject: impl FnOnce(TcpRejectReason),
) -> std::io::Result<Option<&Strategy>> {
    match profiles.map_or(TcpProfileDecision::Pass, |profiles| {
        profiles.for_tcp(protocol)
    }) {
        TcpProfileDecision::Apply(strategy) => Ok(Some(strategy)),
        TcpProfileDecision::Pass => Ok(None),
        TcpProfileDecision::Reject(reason) => {
            record_reject(reason);
            Err(rejection(reason))
        }
    }
}
fn rejection(reason: TcpRejectReason) -> std::io::Error {
    let message = match reason {
        TcpRejectReason::Explicit(TcpProtocol::Tls) => {
            "TLS rejected by the explicit TCP branch of the selected anti_dpi binding"
        }
        TcpRejectReason::Explicit(TcpProtocol::Http) => {
            "HTTP rejected by the explicit TCP branch of the selected anti_dpi binding"
        }
        TcpRejectReason::Unmatched => {
            "unmatched TCP protocol rejected by the selected anti_dpi binding"
        }
    };
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

impl<'a> TcpRegistration<'a> {
    fn new(
        (description, context): (&'a RuleDescription, &'a FlowContext),
        path: &SelectedPath,
        remote_location: ResolvedLocation,
        info: FlowInfo,
    ) -> Self {
        let names = path.route_names();
        Self {
            description,
            context,
            remote_location,
            names,
            origins: if context.registry.close_on_selection {
                path.manual_origins()
            } else {
                Vec::new()
            },
            info,
        }
    }
    fn register(self, early_bytes: usize, stream: &dyn AsyncStream) -> FlowGuard {
        if let Some(notes) = &self.info.notes {
            notes.event(
                Phase::Setup,
                format_args!("outbound ready; peer {:?}", stream.peer_addr()),
            );
        }
        let mut guard = register_flow(
            (self.description, self.context),
            "tcp",
            &self.remote_location,
            self.names,
            self.info,
        );
        bind_selectors(&mut guard, self.origins.iter());
        guard.entry.counters.download(early_bytes);
        guard
    }
}
impl<'a> DialedTcp<'a> {
    pub(crate) fn direct_bound_addr(&self) -> Option<std::net::SocketAddr> {
        if self.direct {
            self.result.client_stream.local_addr()
        } else {
            None
        }
    }

    fn finish_with_bound_addr(
        self,
        strategy: Option<Strategy>,
        prepared: PreparedSplits,
    ) -> ConnectedTcp {
        ConnectedTcp {
            direct_bound_addr: self.direct_bound_addr(),
            setup: self.finish(strategy, prepared),
        }
    }

    pub(crate) fn finish_profile(
        mut self,
        prefix: TcpPrefix<'_>,
        protocol: Option<crate::rules::Protocol>,
    ) -> std::io::Result<TcpClientSetupResult> {
        let length = prefix.bytes.len();
        let strategy = self.profile(prefix.protocol)?;
        let prepared = strategy.map_or_else(PreparedSplits::default, |strategy| {
            crate::anti_dpi::prepare_tcp_splits(*strategy, Some(prefix), self.direct)
        });
        require_preparation(self.profiles, strategy, prepared, length).inspect_err(|_| {
            if let Some(registration) = &self.registration {
                registration.context.registry.record_required_failure();
            }
        })?;
        if let Some(registration) = &mut self.registration {
            registration.info.sniff_protocol = protocol;
        }
        Ok(self.finish(strategy.copied(), prepared))
    }

    fn profile(&self, protocol: Option<TcpProtocol>) -> io::Result<Option<&'a Strategy>> {
        select_tcp_profile(self.profiles, protocol, |reason| {
            if let Some(registration) = &self.registration {
                registration
                    .context
                    .registry
                    .record_anti_dpi_tcp_reject(reason);
            }
        })
    }
    fn finish(
        mut self,
        strategy: Option<Strategy>,
        prepared: PreparedSplits,
    ) -> TcpClientSetupResult {
        let early_bytes = self.result.early_data.as_ref().map_or(0, Vec::len);
        let guard = self.registration.map(|registration| {
            registration.register(early_bytes, self.result.client_stream.as_ref())
        });
        if let Some(strategy) = strategy {
            self.result.client_stream = crate::anti_dpi::wrap_tcp(
                self.result.client_stream,
                strategy,
                prepared,
                guard.as_ref().map(|guard| &guard.entry),
            );
        }
        if let Some(guard) = guard {
            self.result.client_stream = track(self.result.client_stream, guard);
        }
        self.result
    }
}

fn track(stream: Box<dyn AsyncStream>, guard: FlowGuard) -> Box<dyn AsyncStream> {
    Box::new(crate::control::tracked_stream::TrackedStream::new(
        stream, guard,
    ))
}
pub(super) fn auto_requires_tls() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "anti_dpi_auto requires a validated TLS ClientHello over TCP",
    )
}
