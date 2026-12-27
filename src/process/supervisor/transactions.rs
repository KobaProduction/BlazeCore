//! Only the supervisor owns publication and history. Only explicit save writes to disk.
use super::{
    ApiReloadOutcome as Outcome, Mode, Operation, PreparedServers, ReloadInput, ReloadTrigger,
    config,
};
use crate::config::runtime_change::{activation_conflicts, changes, sections};
use serde_json::json;
use std::sync::Arc;

mod persist;

#[derive(Default)]
pub(super) struct History {
    previous: Option<Arc<config::ConfigSource>>,
}

impl History {
    pub(super) fn record(&mut self, old: &PreparedServers, new: &PreparedServers) {
        if old.config_source != new.config_source {
            self.previous.clone_from(&old.config_source);
        }
    }

    pub(super) async fn input(
        &self,
        trigger: &mut ReloadTrigger,
        active: &mut PreparedServers,
        paths: &[String],
    ) -> Result<ReloadInput, Outcome> {
        let ReloadTrigger::Api(request) = trigger else {
            return Ok(trigger.take_input());
        };
        let generation = request.expected_generation;
        let operation = std::mem::replace(&mut request.operation, Operation::Files);
        let active_revision = Revision::new(generation, active)?;
        match operation {
            Operation::Files => Ok(trigger.take_input()),
            Operation::Save => active_revision.save(paths).await,
            Operation::Inspect => Err(active_revision.inspect(self.previous.is_some())),
            Operation::Change(change, mode) => {
                active_revision
                    .stage(change, mode, self.previous.clone())
                    .await
            }
        }
    }
}
struct Revision<'a> {
    generation: u64,
    source: Arc<config::ConfigSource>,
    active: &'a mut PreparedServers,
}
impl<'a> Revision<'a> {
    fn new(generation: u64, active: &'a mut PreparedServers) -> Result<Self, Outcome> {
        let source = active.config_source.clone().ok_or(Outcome::Rejected)?;
        Ok(Self {
            generation,
            source,
            active,
        })
    }
    fn dirty(&self) -> bool {
        self.active.file_source.as_ref() != Some(&self.source)
    }
    fn inspect(&self, can_rollback: bool) -> Outcome {
        Outcome::Report(
            json!({"generation":self.generation,"dirty":self.dirty(),"can_rollback":can_rollback,"sections":sections(self.source.document())}),
        )
    }
    async fn save(self, paths: &[String]) -> Result<ReloadInput, Outcome> {
        let Self {
            generation,
            source,
            active,
        } = self;
        let [path] = paths else {
            return Err(Outcome::Rejected);
        };
        let saved = active.file_source.clone().ok_or(Outcome::Rejected)?;
        let updated = persist::save(path, saved, source)
            .await
            .map_err(|_| Outcome::Rejected)?;
        active.file_source = Some(updated.clone());
        active.config_source = Some(updated);
        Err(Outcome::Report(
            json!({"generation":generation,"dirty":false,"status":"saved"}),
        ))
    }
    async fn stage(
        &self,
        change: config::runtime_change::Change,
        mode: Mode,
        previous: Option<Arc<config::ConfigSource>>,
    ) -> Result<ReloadInput, Outcome> {
        let candidate = change
            .prepare(
                self.source.clone(),
                previous,
                self.active.file_source.clone(),
            )
            .await
            .map_err(|_| Outcome::Rejected)?;
        self.evaluate(candidate, mode).await
    }

    async fn evaluate(
        &self,
        candidate: config::ConfigCandidate,
        mode: Mode,
    ) -> Result<ReloadInput, Outcome> {
        let next = candidate.source.as_ref().ok_or(Outcome::Rejected)?;
        let before = self.source.document();
        let after = next.document();
        let blocked = activation_conflicts(before, after);
        if !blocked.is_empty() {
            return Err(Outcome::RestartRequired(blocked));
        }
        if !matches!(mode, Mode::Apply | Mode::Switch(_)) {
            return self.preview(candidate).await;
        }
        if before == after {
            return Err(Outcome::Report(
                json!({"generation":self.generation,"status":"unchanged","dirty":self.dirty()}),
            ));
        }
        Ok(ReloadInput::Staged(Box::new(candidate)))
    }
    async fn preview(&self, candidate: config::ConfigCandidate) -> Result<ReloadInput, Outcome> {
        let before = self.source.document();
        let source = candidate.source.as_ref().ok_or(Outcome::Rejected)?;
        let after = source.document();
        config::compile_for_runtime(
            candidate.configs,
            None,
            false,
            self.active.workers,
            self.active.browser.clone(),
        )
        .await
        .map_err(|_| Outcome::Rejected)?;
        Err(Outcome::Report(
            json!({"generation":self.generation,"valid":true,
                "changed_sections":changes(before,after),"unchanged":before==after
            }),
        ))
    }
}

#[cfg(all(
    any(unix, windows),
    any(feature = "flow-stack", not(target_os = "linux"))
))]
pub(super) async fn prepare_update(
    previous: &PreparedServers,
    candidate: &mut PreparedServers,
    active: &super::RunningServers,
) -> std::io::Result<super::super::PreparedUpdate> {
    let (generation, routes) = prepare_routes(candidate)?;
    let clients = candidate
        .wireguard
        .stage_clients(&mut candidate.dns, &active.wireguard)
        .await?;
    let keep_listeners = previous
        .config_source
        .as_ref()
        .zip(candidate.config_source.as_ref())
        .is_some_and(|(old, new)| {
            config::runtime_change::same_listeners(old.document(), new.document())
        });
    Ok(super::super::PreparedUpdate {
        generation,
        routes: Some(routes),
        clients,
        keep_listeners,
    })
}

#[cfg(all(
    any(unix, windows),
    any(feature = "flow-stack", not(target_os = "linux"))
))]
fn prepare_routes(
    candidate: &mut PreparedServers,
) -> std::io::Result<(u64, crate::routing::live::Pending)> {
    let generation = candidate
        .generation
        .as_ref()
        .ok_or_else(|| std::io::Error::other("missing runtime candidate generation"))?
        .id;
    let factory = crate::tcp::chain_builder::ClientTransportFactory::new(
        &candidate.resources,
        candidate.workers,
        candidate.security.clock(),
        &candidate.egress,
    );
    let routes =
        crate::routing::live::Table::prepare(&candidate.validated, &mut candidate.dns, &factory)?;
    Ok((generation, routes))
}

#[cfg(all(
    any(unix, windows),
    any(feature = "flow-stack", not(target_os = "linux"))
))]
pub(super) async fn retire_outbounds(
    policy: crate::config::runtime_change::FlowPolicy,
    retired: &mut crate::wireguard::Running,
    routes: &crate::routing::live::Table,
    control: Option<&crate::control::runtime::ControlService>,
    old: &PreparedServers,
    new: &PreparedServers,
) {
    if let (Some(service), Some(before), Some(after), Some(generation)) = (
        control,
        &old.config_source,
        &new.config_source,
        &new.generation,
    ) {
        if service.runtime.flows.switch(policy, generation.id, retired) {
            return;
        }
        routes
            .retire_flows(
                &service.runtime.flows,
                generation.id,
                before.document(),
                after.document(),
            )
            .await;
    }
}
