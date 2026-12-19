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

impl Session {
    pub(super) fn new(
        source: Arc<ConfigSource>,
        attached: bool,
        config: &mut ValidatedConfigs,
    ) -> io::Result<Self> {
        let flows = Arc::new(FlowRegistry::live_configuration(false, false));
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

    pub(super) async fn serve(
        &mut self,
        tunnel: impl Future<Output = io::Result<()>>,
        selection: &SessionSelection,
        runtime: &mut MobileResources,
        running: &mut MobileRunning,
        factory: &ClientTransportFactory<'_>,
    ) -> io::Result<()> {
        let (sender, mut receiver) = mpsc::channel::<Request>(1);
        selection
            .updates
            .set(sender)
            .map_err(|_| io::Error::other("duplicate runtime owner"))?;
        tokio::pin!(tunnel);
        loop {
            let request = match tunnel_first(tunnel.as_mut(), receiver.recv()).await {
                ControlFlow::Break(stopped) => return stopped,
                ControlFlow::Continue(request) => {
                    request.ok_or_else(|| io::Error::other("runtime channel closed"))?
                }
            };
            let result = match tunnel_first(
                tunnel.as_mut(),
                self.handle(request.command, selection, runtime, running, factory),
            )
            .await
            {
                ControlFlow::Break(stopped) => return stopped,
                ControlFlow::Continue(reply) => reply,
            };
            let _ = request.reply.send(
                result
                    .unwrap_or_else(|_| json!({"status":"rejected","generation":self.generation})),
            );
        }
    }

    fn report(&self, status: &str) -> Value {
        json!({"status":status,"generation":self.generation,"anti_dpi_failures":self.flows.anti_dpi_failures(),"dirty":self.initial != self.active,"can_rollback":self.previous.is_some()})
    }

    async fn handle(
        &mut self,
        command: Command,
        selection: &SessionSelection,
        runtime: &mut MobileResources,
        running: &mut MobileRunning,
        factory: &ClientTransportFactory<'_>,
    ) -> io::Result<Value> {
        if command.op == Action::Status {
            return Ok(self.report("ready"));
        }
        if command.generation != Some(self.generation) {
            return Ok(self.report("stale"));
        }
        let policy = command.flow_policy;
        let preview = matches!(command.op, Action::Validate | Action::Preview);
        let candidate = command
            .change()?
            .prepare(
                self.active.clone(),
                self.previous.clone(),
                Some(self.initial.clone()),
            )
            .await?;
        let source = candidate
            .source
            .ok_or_else(|| io::Error::other("missing source"))?;
        let before = self.active.document();
        let after = source.document();
        let fields = conflicts(before, after);
        if !fields.is_empty() {
            return Ok(
                json!({"status":"restart_required","generation":self.generation,"fields":fields}),
            );
        }
        if before == after {
            return Ok(self.report("unchanged"));
        }
        let next = self
            .generation
            .checked_add(1)
            .ok_or_else(|| io::Error::other("generation overflow"))?;
        let mut config = validate_candidate(candidate.configs, self.attached).await?;
        validate_mobile_tun(&config.configs, self.attached)?;
        crate::control::rules::attach(&mut config, next, Some(self.flows.clone()))?;
        let mut prepared = Candidate::prepare(config, runtime, factory).await?;
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
        if !prepared.wireguard.retains_bindings(&running.wireguard) {
            return Err(io::Error::other("embedded WireGuard binding changed"));
        }
        if preview {
            return Ok(
                json!({"status":"valid","generation":self.generation,"changed_sections":changes(before,after)}),
            );
        }
        let staged = prepared
            .wireguard
            .stage_clients(&mut prepared.dns, &running.wireguard)
            .await?;
        let probes = crate::control::probes::ProbeState::for_workers(
            prepared.dns.get_for_server(None),
            prepared.dns.forbidden_ranges().to_vec(),
            factory,
        );
        let mut retired = selection.publish_with(prepared.catalog, Some(probes), || {
            let retired = prepared
                .wireguard
                .commit_clients(&mut running.wireguard, staged);
            prepared.dns.publish_fake_pools();
            running.snapshots = Some(prepared.dns.snapshot_task());
            runtime.dns = prepared.dns;
            runtime.wireguard = prepared.wireguard;
            self.routes.publish(prepared.routes);
            retired
        })?;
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
        let endpoints = crate::config::tun_endpoint_ips(&config.configs).collect::<Vec<_>>();
        let protect_endpoints = crate::config::protects_tun_endpoints(&config.configs);
        let mut dns = DnsRegistry::prepare_validated(
            &mut config,
            Some(&runtime.dns),
            crate::dns::TunProtection {
                endpoints: &endpoints,
                protect_endpoints,
            },
            factory,
        )
        .await?;
        dns.stage_new_fake_pools(&runtime.dns);
        let routes = Table::prepare(&config, &mut dns, factory)?;
        Ok(Self {
            routes,
            dns,
            wireguard,
            catalog: config.catalog,
        })
    }
}

fn conflicts(before: &Value, after: &Value) -> Vec<String> {
    let mut fields = activation_conflicts(before, after);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        future::{pending, ready},
        sync::atomic::{AtomicBool, Ordering},
        time::Duration,
    };
    use tokio::{sync::oneshot, time::timeout};

    #[tokio::test]
    async fn tunnel_shutdown_wins_when_work_is_also_ready() {
        let mut polled = false;
        let work = poll_fn(|_| {
            polled = true;
            Poll::Ready(7)
        });
        let result = tunnel_first(pin!(ready(Ok(()))), work).await;
        assert!(matches!(result, ControlFlow::Break(Ok(()))));
        assert!(!polled);
    }

    #[tokio::test]
    async fn work_can_complete_before_the_tunnel() {
        let result = tunnel_first(pin!(pending()), ready(7)).await;
        assert!(matches!(result, ControlFlow::Continue(7)));
    }

    struct Dropped(Arc<AtomicBool>);

    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn tunnel_wakeup_cancels_pending_work() {
        let (stop, stopped) = oneshot::channel();
        let (started, work_polled) = oneshot::channel();
        let dropped = Arc::new(AtomicBool::new(false));
        let cleanup = Dropped(dropped.clone());
        let race = tokio::spawn(async move {
            let tunnel = async {
                stopped.await.unwrap();
                Ok(())
            };
            let work = async move {
                let _cleanup = cleanup;
                started.send(()).unwrap();
                pending::<()>().await
            };
            tunnel_first(pin!(tunnel), work).await
        });
        timeout(Duration::from_secs(2), work_polled)
            .await
            .unwrap()
            .unwrap();
        assert!(!dropped.load(Ordering::SeqCst));
        stop.send(()).unwrap();
        let result = timeout(Duration::from_secs(2), race)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(result, ControlFlow::Break(Ok(()))));
        assert!(dropped.load(Ordering::SeqCst));
    }
}
