//! An embedded session has one mutation owner. The service future drives
//! commands alongside the original TUN future, including during preparation.
use super::{
    ClientTransportFactory, ConfigSource, DnsRegistry, MobileResources, MobileRunning,
    validate_candidate, validate_mobile_tun,
};
use crate::{
    config::{
        ValidatedConfigs,
        runtime_change::{Change, activation_conflicts, changes},
        runtime_edit::{Edit, decode_request},
    },
    control::flows::FlowRegistry,
    ffi::selection::SessionSelection,
    routing::live::{Pending, Table},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    future::poll_fn,
    io,
    ops::ControlFlow,
    pin::{Pin, pin},
    sync::Arc,
    task::Poll,
};
use tokio::sync::mpsc;

mod bridge;
#[cfg(test)]
mod tests;

#[cfg(target_os = "android")]
pub(crate) use bridge::execute;
#[cfg(any(
    target_os = "android",
    target_os = "ios",
    all(target_os = "macos", feature = "ffi")
))]
pub use bridge::{blazecore_free_runtime_json, blazecore_runtime_config};

pub(crate) struct Request {
    command: Command,
    reply: std::sync::mpsc::SyncSender<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    #[serde(default)]
    flow_policy: crate::config::runtime_change::FlowPolicy,
    op: Action,
    generation: Option<u64>,
    config: Option<Value>,
    changes: Option<Vec<Edit>>,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Action {
    Status,
    Validate,
    Preview,
    Replace,
    Patch,
    Revert,
    Rollback,
}

impl Command {
    fn change(self) -> io::Result<Change> {
        match (self.op, self.config, self.changes) {
            (Action::Patch | Action::Validate | Action::Preview, None, Some(edits)) => {
                Ok(Change::Patch(edits))
            }
            (Action::Replace | Action::Validate | Action::Preview, Some(document), None) => {
                Ok(Change::Replace(document))
            }
            (Action::Rollback, None, None) => Ok(Change::Rollback),
            (Action::Revert, None, None) => Ok(Change::Revert),
            _ => Err(io::Error::other("invalid runtime operation")),
        }
    }
}

pub(super) struct Session {
    generation: u64,
    attached: bool,
    initial: Arc<ConfigSource>,
    active: Arc<ConfigSource>,
    previous: Option<Arc<ConfigSource>>,
    flows: Arc<FlowRegistry>,
    pub(super) routes: Table,
}

struct Candidate {
    dns: DnsRegistry,
    routes: Pending,
    catalog: Option<crate::control::catalog::Catalog>,
    wireguard: crate::wireguard::Prepared,
}
pub(super) struct Active<'a, 'factory> {
    pub(super) selection: &'a SessionSelection,
    pub(super) runtime: &'a mut MobileResources,
    pub(super) running: &'a mut MobileRunning,
    pub(super) factory: &'a ClientTransportFactory<'factory>,
}
impl Update {
    fn new(
        source: Arc<ConfigSource>,
        next: u64,
        policy: crate::config::runtime_change::FlowPolicy,
    ) -> Self {
        Self {
            source,
            next,
            policy,
        }
    }
}
struct Update {
    source: Arc<ConfigSource>,
    next: u64,
    policy: crate::config::runtime_change::FlowPolicy,
}
impl Request {
    fn respond(
        reply: std::sync::mpsc::SyncSender<Value>,
        result: io::Result<Value>,
        generation: u64,
    ) {
        let _ = reply
            .send(result.unwrap_or_else(|_| json!({"status":"rejected","generation":generation})));
    }
}
impl Session {
    pub(super) fn new(
        source: Arc<ConfigSource>,
        attached: bool,
        config: &mut ValidatedConfigs,
    ) -> io::Result<Self> {
        let flows = Arc::new(FlowRegistry::live_configuration(false));
        crate::control::rules::attach(config, 1, Some(flows.clone()))?;
        Ok(Self {
            generation: 1,
            attached,
            initial: source.clone(),
            active: source,
            previous: None,
            flows,
            routes: Table::default(),
        })
    }

    fn register_updates(selection: &SessionSelection) -> io::Result<mpsc::Receiver<Request>> {
        let (sender, receiver) = mpsc::channel(1);
        selection
            .updates
            .set(sender)
            .map_err(|_| io::Error::other("duplicate runtime owner"))?;
        Ok(receiver)
    }
    pub(super) async fn serve(
        &mut self,
        tunnel: impl Future<Output = io::Result<()>>,
        mut active: Active<'_, '_>,
    ) -> io::Result<()> {
        let mut receiver = Self::register_updates(active.selection)?;
        tokio::pin!(tunnel);
        loop {
            let request = match tunnel_first(tunnel.as_mut(), receiver.recv()).await {
                ControlFlow::Break(stopped) => return stopped,
                ControlFlow::Continue(request) => {
                    request.ok_or_else(|| io::Error::other("runtime channel closed"))?
                }
            };
            let work = self.handle(request.command, &mut active);
            let result = match tunnel_first(tunnel.as_mut(), work).await {
                ControlFlow::Break(stopped) => return stopped,
                ControlFlow::Continue(reply) => reply,
            };
            Request::respond(request.reply, result, self.generation);
        }
    }

    fn report(&self, status: &str) -> Value {
        json!({"status":status,"generation":self.generation,"anti_dpi_failures":self.flows.anti_dpi_failures(),"dirty":self.initial != self.active,"can_rollback":self.previous.is_some()})
    }

    async fn handle(&mut self, command: Command, active: &mut Active<'_, '_>) -> io::Result<Value> {
        if let Some(report) = self.status(&command) {
            return Ok(report);
        }
        let policy = command.flow_policy;
        let preview = matches!(command.op, Action::Validate | Action::Preview);
        let candidate = self.change(command).await?;
        let source = candidate
            .source
            .ok_or_else(|| io::Error::other("missing source"))?;
        if let Some(report) = self.check_source(&source) {
            return Ok(report);
        }
        let (next, prepared) = self.prepare(candidate.configs, active).await?;
        if preview {
            return Ok(self.preview(&source));
        }
        let update = Update::new(source, next, policy);
        self.apply(active, update, prepared).await
    }

    fn preview(&self, source: &ConfigSource) -> Value {
        let sections = changes(self.active.document(), source.document());
        json!({"status":"valid","generation":self.generation,"changed_sections":sections})
    }

    fn status(&self, command: &Command) -> Option<Value> {
        if command.op == Action::Status {
            return Some(self.report("ready"));
        }
        if command.generation != Some(self.generation) {
            return Some(self.report("stale"));
        }
        None
    }
    async fn change(&self, command: Command) -> io::Result<crate::config::ConfigCandidate> {
        command
            .change()?
            .prepare(
                self.active.clone(),
                self.previous.clone(),
                Some(self.initial.clone()),
            )
            .await
    }
    fn check_source(&self, source: &ConfigSource) -> Option<Value> {
        let before = self.active.document();
        let after = source.document();
        let fields = conflicts(before, after);
        if !fields.is_empty() {
            return Some(
                json!({"status":"restart_required","generation":self.generation,"fields":fields}),
            );
        }
        if before == after {
            return Some(self.report("unchanged"));
        }
        None
    }
    async fn prepare(
        &self,
        configs: Vec<crate::config::Config>,
        active: &mut Active<'_, '_>,
    ) -> io::Result<(u64, Candidate)> {
        let next = self
            .generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("generation overflow"))?;
        let mut config = validate_candidate(configs, self.attached).await?;
        validate_mobile_tun(&config.configs, self.attached)?;
        crate::control::rules::attach(&mut config, next, Some(self.flows.clone()))?;
        let prepared = Candidate::prepare(config, active.runtime, active.factory).await?;
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
        if !prepared
            .wireguard
            .retains_bindings(&active.running.wireguard)
        {
            return Err(io::Error::other("embedded WireGuard binding changed"));
        }
        Ok((next, prepared))
    }
    async fn apply(
        &mut self,
        active: &mut Active<'_, '_>,
        update: Update,
        prepared: Candidate,
    ) -> io::Result<Value> {
        let Update {
            source,
            next,
            policy,
        } = update;
        let mut retired = prepared.publish(active, &self.routes).await?;
        let before = self.active.document();
        let after = source.document();
        if !self.flows.switch(policy, next, &mut retired) {
            self.routes
                .retire_flows(&self.flows, next, before, after)
                .await;
        }
        self.previous = Some(std::mem::replace(&mut self.active, source));
        self.generation = next;
        retired.stop().await;
        Ok(self.report("applied"))
    }
}
impl Candidate {
    async fn publish(
        mut self,
        active: &mut Active<'_, '_>,
        routes: &Table,
    ) -> io::Result<crate::wireguard::Running> {
        let staged = self
            .wireguard
            .stage_clients(&mut self.dns, &active.running.wireguard)
            .await?;
        let probes = self.probes(active.factory);
        active
            .selection
            .publish_with(self.catalog, Some(probes), || {
                let retired = self
                    .wireguard
                    .commit_clients(&mut active.running.wireguard, staged);
                self.dns.publish_fake_pools();
                active.running.snapshots = Some(self.dns.snapshot_task());
                active.runtime.dns = self.dns;
                active.runtime.wireguard = self.wireguard;
                routes.publish(self.routes);
                retired
            })
    }
    fn probes(
        &mut self,
        factory: &ClientTransportFactory<'_>,
    ) -> crate::control::probes::ProbeState {
        crate::control::probes::ProbeState::for_workers(
            self.dns.get_for_probes(),
            self.dns.forbidden_ranges().to_vec(),
            factory,
        )
    }
}

impl Candidate {
    async fn prepare(
        mut config: ValidatedConfigs,
        runtime: &MobileResources,
        factory: &ClientTransportFactory<'_>,
    ) -> io::Result<Self> {
        crate::dns::check_interception(&config.configs, &config.dns_groups, factory.egress())
            .await?;
        let wireguard = crate::wireguard::Prepared::for_reload(
            &mut config,
            runtime.dns.forbidden_ranges(),
            factory,
            Some(&runtime.wireguard),
        )
        .await?;
        config.refresh_catalog()?;
        let mut dns = Self::prepare_dns(&mut config, runtime, factory).await?;
        let routes = Table::prepare(&config, &mut dns, factory)?;
        Ok(Self {
            routes,
            dns,
            wireguard,
            catalog: config.catalog,
        })
    }

    async fn prepare_dns(
        config: &mut ValidatedConfigs,
        runtime: &MobileResources,
        factory: &ClientTransportFactory<'_>,
    ) -> io::Result<DnsRegistry> {
        let endpoints = crate::config::tun_endpoint_ips(&config.configs).collect::<Vec<_>>();
        let protect_endpoints = crate::config::protects_tun_endpoints(&config.configs);
        let dns = DnsRegistry::prepare_validated(
            config,
            Some(&runtime.dns),
            crate::dns::TunProtection {
                endpoints: &endpoints,
                protect_endpoints,
            },
            factory,
        )
        .await?;
        dns.stage_new_fake_pools(&runtime.dns);
        Ok(dns)
    }
}

fn conflicts(before: &Value, after: &Value) -> Vec<String> {
    let mut fields = activation_conflicts(before, after);
    inbound_conflicts(before, after, &mut fields);
    for key in changes(&before["settings"], &after["settings"]) {
        if key != "anti_dpi_profiles" {
            fields.push(format!(
                "/settings/{}",
                key.replace('~', "~0").replace('/', "~1")
            ));
        }
    }
    if before["certificates"] != after["certificates"] {
        fields.push("/certificates".into());
    }
    fields
}

fn inbound_conflicts(before: &Value, after: &Value, fields: &mut Vec<String>) {
    for name in changes(&before["inbounds"], &after["inbounds"]) {
        if !crate::config::runtime_change::same_binding(
            &before["inbounds"][name],
            &after["inbounds"][name],
        ) && !before["inbounds"][name]["tun"].is_object()
            && !after["inbounds"][name]["tun"].is_object()
        {
            fields.push(format!(
                "/inbounds/{}",
                name.replace('~', "~0").replace('/', "~1")
            ));
        }
    }
}

// Keep polling the same TUN future, with shutdown taking priority on every wake.
async fn tunnel_first<T>(
    mut tunnel: Pin<&mut impl Future<Output = io::Result<()>>>,
    work: impl Future<Output = T>,
) -> ControlFlow<io::Result<()>, T> {
    let mut work = pin!(work);
    poll_fn(|cx| match tunnel.as_mut().poll(cx) {
        Poll::Ready(stopped) => Poll::Ready(ControlFlow::Break(stopped)),
        Poll::Pending => work.as_mut().poll(cx).map(ControlFlow::Continue),
    })
    .await
}
