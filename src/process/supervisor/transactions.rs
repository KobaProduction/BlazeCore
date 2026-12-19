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
        let source = active.config_source.clone().ok_or(Outcome::Rejected)?;
        let dirty = active.file_source.as_ref() != Some(&source);
        let (change, mode) = match operation {
            Operation::Files => return Ok(trigger.take_input()),
            Operation::Save => {
                let [path] = paths else {
                    return Err(Outcome::Rejected);
                };
                let saved = active.file_source.clone().ok_or(Outcome::Rejected)?;
                let updated = persist::save(path, saved, source)
                    .await
                    .map_err(|_| Outcome::Rejected)?;
                active.file_source = Some(updated.clone());
                active.config_source = Some(updated);
                return Err(Outcome::Report(
                    json!({"generation":generation,"dirty":false,"status":"saved"}),
                ));
            }
            Operation::Inspect => {
                return Err(Outcome::Report(json!({
                    "generation":generation, "dirty":dirty, "can_rollback":self.previous.is_some(),
                    "sections":sections(source.document())
                })));
            }
            Operation::Change(change, mode) => (change, mode),
        };
        let candidate = change
            .prepare(
                source.clone(),
                self.previous.clone(),
                active.file_source.clone(),
            )
            .await
            .map_err(|_| Outcome::Rejected)?;
        let next = candidate.source.as_ref().ok_or(Outcome::Rejected)?;
        let before = source.document();
        let after = next.document();
        let blocked = activation_conflicts(before, after);
        if !blocked.is_empty() {
            return Err(Outcome::RestartRequired(blocked));
        }
        if !matches!(mode, Mode::Apply | Mode::Switch(_)) {
            config::compile_for_runtime(
                candidate.configs,
                None,
                false,
                active.workers,
                active.browser.clone(),
            )
            .await
            .map_err(|_| Outcome::Rejected)?;
            return Err(Outcome::Report(
                json!({"generation":generation,"valid":true,
                    "changed_sections":changes(before,after),"unchanged":before==after
                }),
            ));
        }
        if before == after {
            return Err(Outcome::Report(
                json!({"generation":generation,"status":"unchanged","dirty":dirty}),
            ));
        }
        Ok(ReloadInput::Staged(Box::new(candidate)))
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
