#[cfg(test)]
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

use blazecore_application::selection::{SelectionError, SelectionState};
use blazecore_domain::manual_selection::SelectionError as RuleError;
pub use blazecore_domain::manual_selection::{Choices, SelectorDefinition, SelectorDefinitions};
use parking_lot::RwLock;

use super::store::{ExplicitSelections, SelectionStore};

type GroupFlows = HashMap<String, CancellationToken>;

#[derive(Debug, Default)]
pub struct SelectionView {
    definitions: SelectorDefinitions,
    choices: RwLock<Arc<Choices>>,
    flows: parking_lot::Mutex<HashMap<String, GroupFlows>>,
    pub automatic: super::url_test::AutomaticGroups,
}

impl SelectionView {
    pub fn snapshot(&self) -> Arc<Choices> {
        self.choices.read().clone()
    }

    pub fn definitions(&self) -> &SelectorDefinitions {
        &self.definitions
    }

    fn publish_choices(&self, choices: Arc<Choices>, preserve: bool) {
        let mut previous = self.choices.write();
        // Preserves the snapshot identity when effective choices have not changed.
        if **previous == *choices {
            return;
        }
        let retired = if preserve {
            Vec::new()
        } else {
            self.retire(&previous, &choices)
        };
        self.automatic.choices_changed();
        *previous = choices;
        drop(previous);
        for token in retired.into_iter().flat_map(HashMap::into_values) {
            token.cancel();
        }
    }

    fn retire(
        &self,
        previous: &Choices,
        choices: &Choices,
    ) -> Vec<HashMap<String, CancellationToken>> {
        let mut flows = self.flows.lock();
        previous
            .iter()
            .filter(|(group, member)| choices.get(*group) != Some(*member))
            .filter_map(|(group, _)| flows.remove(group))
            .collect::<Vec<_>>()
    }
}

/// A flow can cross several nested selectors. Keep each binding alive only
/// for the lifetime of the flow, including on failed or cancelled setup.
#[derive(Debug)]
pub(crate) struct Binding {
    view: Arc<SelectionView>,
    group: String,
    id: String,
}

impl Drop for Binding {
    fn drop(&mut self) {
        let mut flows = self.view.flows.lock();
        if let Some(entries) = flows.get_mut(&self.group) {
            entries.remove(&self.id);
            if entries.is_empty() {
                flows.remove(&self.group);
            }
        }
    }
}

impl SelectionView {
    pub(crate) fn bind(
        self: &Arc<Self>,
        group: &str,
        member: &str,
        entry: &super::flows::FlowEntry,
    ) -> Option<Binding> {
        // Hold the read lock through insertion so publication cannot miss a
        // flow which finished dialing concurrently with an outbound change.
        let current = self.choices.read();
        let selected = current.get(group)?;
        if selected != member {
            drop(current);
            entry.cancel.cancel();
            return None;
        }
        let mut flows = self.flows.lock();
        let entries = flows.entry(group.to_owned()).or_default();
        if entries.contains_key(&entry.id) {
            return None;
        }
        entries.insert(entry.id.clone(), entry.cancel.clone());
        Some(Binding {
            view: self.clone(),
            group: group.to_owned(),
            id: entry.id.clone(),
        })
    }
}

pub struct SelectionOwner {
    state: SelectionState,
    store: Option<SelectionStore>,
    active: Arc<SelectionView>,
}

impl SelectionOwner {
    pub fn new(path: Option<&Path>) -> io::Result<Self> {
        let (store, explicit) = match path {
            Some(path) => {
                let (store, explicit) = SelectionStore::open(path)?;
                (Some(store), explicit)
            }
            None => (None, ExplicitSelections::new()),
        };
        Ok(Self {
            state: SelectionState::new(explicit),
            store,
            active: Arc::default(),
        })
    }

    pub fn prepare(&self, definitions: SelectorDefinitions) -> io::Result<Arc<SelectionView>> {
        let choices = self
            .state
            .prepare(&definitions, &self.store)
            .map_err(selection_error)?;
        Ok(Arc::new(SelectionView {
            choices: RwLock::new(Arc::new(choices)),
            definitions,
            flows: Default::default(),
            automatic: Default::default(),
        }))
    }

    pub fn activate(&mut self, candidate: Arc<SelectionView>) -> io::Result<()> {
        self.reconcile(&candidate)?;
        let stale = candidate
            .definitions
            .iter()
            .filter(|(name, definition)| {
                self.state
                    .explicit()
                    .get(*name)
                    .is_some_and(|member| !definition.members.contains(member))
            })
            .count();
        if stale != 0 {
            log::warn!(
                "Ignoring {stale} saved selector choices whose members are no longer configured"
            );
        }
        self.active = candidate;
        Ok(())
    }

    pub fn reconcile(&self, candidate: &SelectionView) -> io::Result<()> {
        let choices = self
            .state
            .reconcile(&candidate.definitions, &self.store)
            .map_err(selection_error)?;
        candidate.publish_choices(Arc::new(choices), false);
        Ok(())
    }

    #[cfg(test)]
    pub fn select(&mut self, group: &str, member: &str) -> io::Result<()> {
        self.select_with_policy(group, member, false)
    }

    pub(crate) fn select_with_policy(
        &mut self,
        group: &str,
        member: &str,
        preserve: bool,
    ) -> io::Result<()> {
        let choices = self
            .state
            .select(&self.active.definitions, group, member, &mut self.store)
            .map_err(selection_error)?;
        self.active.publish_choices(Arc::new(choices), preserve);
        Ok(())
    }
}

fn selection_error(error: SelectionError<io::Error>) -> io::Error {
    match error {
        SelectionError::Rule(RuleError::UnknownSelector) => {
            io::Error::new(io::ErrorKind::NotFound, "selector does not exist")
        }
        SelectionError::Rule(RuleError::UnknownMember) => io::Error::new(
            io::ErrorKind::InvalidInput,
            "member does not belong to selector",
        ),
        SelectionError::Rule(RuleError::InvalidDefinition) => io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid selector name, membership, or default",
        ),
        SelectionError::Persistence(error) => error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn definitions(default: &str) -> SelectorDefinitions {
        BTreeMap::from([(
            "outbound".into(),
            SelectorDefinition {
                members: vec!["east".into(), "west".into()],
                default: Some(default.into()),
            },
        )])
    }

    #[test]
    fn selector_change_cancels_only_bound_flows_and_rejects_late_old_dials() {
        let (mut owner, view) = active_groups();
        let mut first = super::super::flows::test_guard();
        let mut other = super::super::flows::test_guard();
        first
            .bindings
            .push(view.bind("outbound", "east", &first.entry).unwrap());
        other
            .bindings
            .push(view.bind("other", "east", &other.entry).unwrap());
        owner.select("outbound", "east").unwrap();
        assert!(owner.select("outbound", "unknown").is_err());
        assert!(!first.entry.cancel.is_cancelled());
        owner.select("outbound", "west").unwrap();
        assert!(first.entry.cancel.is_cancelled());
        assert!(!other.entry.cancel.is_cancelled());
        let late = super::super::flows::test_guard();
        assert!(view.bind("outbound", "east", &late.entry).is_none());
        assert!(late.entry.cancel.is_cancelled());
        drop(other);
        assert!(view.flows.lock().is_empty());
    }

    fn active_groups() -> (SelectionOwner, Arc<SelectionView>) {
        let mut owner = SelectionOwner::new(None).unwrap();
        let mut groups = definitions("east");
        groups.insert("other".into(), groups["outbound"].clone());
        let view = owner.prepare(groups).unwrap();
        owner.activate(view.clone()).unwrap();
        (owner, view)
    }

    #[test]
    fn no_op_selection_and_reconciliation_preserve_snapshot_identity() {
        let mut owner = SelectionOwner::new(None).unwrap();
        let view = owner.prepare(definitions("east")).unwrap();
        owner.activate(view.clone()).unwrap();
        let snapshot = view.snapshot();
        owner.select("outbound", "east").unwrap();
        assert!(Arc::ptr_eq(&snapshot, &view.snapshot()));
        owner.reconcile(&view).unwrap();
        assert!(Arc::ptr_eq(&snapshot, &view.snapshot()));
        owner.select("outbound", "west").unwrap();
        assert!(!Arc::ptr_eq(&snapshot, &view.snapshot()));
        assert_eq!(snapshot["outbound"], "east");
    }

    #[test]
    fn defaults_remain_configuration_not_explicit_choices() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.db");
        let mut owner = SelectionOwner::new(Some(&path)).unwrap();
        let old = owner.prepare(definitions("east")).unwrap();
        owner.activate(old.clone()).unwrap();
        let new = owner.prepare(definitions("west")).unwrap();
        owner.activate(new.clone()).unwrap();
        assert_eq!(old.snapshot()["outbound"], "east");
        assert_eq!(new.snapshot()["outbound"], "west");
        assert!(!path.exists());
        owner.select("outbound", "west").unwrap();
        drop(owner);
        let owner = SelectionOwner::new(Some(&path)).unwrap();
        let restored = owner.prepare(definitions("east")).unwrap();
        assert_eq!(restored.snapshot()["outbound"], "west");
    }

    #[test]
    fn activation_reconciles_choices_acknowledged_during_preparation() {
        let mut owner = SelectionOwner::new(None).unwrap();
        let old = owner.prepare(definitions("east")).unwrap();
        owner.activate(old.clone()).unwrap();
        let candidate = owner.prepare(definitions("east")).unwrap();
        owner.select("outbound", "west").unwrap();
        owner.activate(candidate.clone()).unwrap();
        assert_eq!(candidate.snapshot()["outbound"], "west");
        owner.select("outbound", "east").unwrap();
        assert_eq!(old.snapshot()["outbound"], "west");
        assert_eq!(candidate.snapshot()["outbound"], "east");
    }

    #[test]
    fn removed_groups_keep_explicit_choices_without_reload_writes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.db");
        let mut owner = SelectionOwner::new(Some(&path)).unwrap();
        owner
            .activate(owner.prepare(definitions("east")).unwrap())
            .unwrap();
        owner.select("outbound", "west").unwrap();
        let before = std::fs::read(&path).unwrap();
        owner
            .activate(owner.prepare(BTreeMap::new()).unwrap())
            .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let restored = owner.prepare(definitions("east")).unwrap();
        owner.activate(restored.clone()).unwrap();
        assert_eq!(restored.snapshot()["outbound"], "west");
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    fn remaining_groups(default: Option<&str>) -> SelectorDefinitions {
        let mut reduced = definitions("east");
        let group = reduced.get_mut("outbound").unwrap();
        group.members = vec!["north".into(), "south".into()];
        group.default = default.map(str::to_owned);
        reduced
    }
    #[test]
    fn removed_members_fall_back_without_overwriting_the_saved_choice() {
        for default in [None, Some("south")] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("cache.db");
            let mut owner = SelectionOwner::new(Some(&path)).unwrap();
            owner
                .activate(owner.prepare(definitions("east")).unwrap())
                .unwrap();
            owner.select("outbound", "west").unwrap();
            let saved = std::fs::read(&path).unwrap();

            let reduced = remaining_groups(default);
            let fallback = owner.prepare(reduced.clone()).unwrap();
            owner.activate(fallback.clone()).unwrap();
            assert_eq!(fallback.snapshot()["outbound"], default.unwrap_or("north"));
            assert_eq!(owner.state.explicit()["outbound"], "west");
            assert_eq!(std::fs::read(&path).unwrap(), saved);

            drop(owner);
            check_reopened(&path, reduced, default, saved);
        }
    }

    fn check_reopened(
        path: &Path,
        reduced: SelectorDefinitions,
        default: Option<&str>,
        saved: Vec<u8>,
    ) {
        let mut owner = SelectionOwner::new(Some(path)).unwrap();
        owner.activate(owner.prepare(reduced).unwrap()).unwrap();
        assert_eq!(
            owner.active.snapshot()["outbound"],
            default.unwrap_or("north")
        );
        let restored = owner.prepare(definitions("east")).unwrap();
        owner.activate(restored.clone()).unwrap();
        assert_eq!(restored.snapshot()["outbound"], "west");
        assert_eq!(std::fs::read(path).unwrap(), saved);
    }

    #[test]
    fn invalid_members_and_defaults_are_rejected() {
        let mut owner = SelectionOwner::new(None).unwrap();
        assert!(owner.prepare(definitions("missing")).is_err());
        owner
            .activate(owner.prepare(definitions("east")).unwrap())
            .unwrap();
        assert!(owner.select("outbound", "missing").is_err());
        assert_eq!(owner.active.snapshot()["outbound"], "east");
    }

    #[test]
    fn failed_save_never_publishes_and_same_choice_retry_rewrites() {
        use super::super::store::FailPoint;
        for fault in [
            FailPoint::Write,
            FailPoint::Rename,
            FailPoint::DirectorySync,
        ] {
            assert_failed_save(fault);
        }
    }

    fn assert_failed_save(fault: super::super::store::FailPoint) {
        use super::super::store::FailPoint;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("cache.db");
        let mut owner = selected_east(&path);
        let snapshot = owner.active.snapshot();
        owner.store.as_mut().unwrap().fail_at = Some(fault);
        let error = owner.select("outbound", "west").unwrap_err();
        assert_eq!(
            error.to_string().contains("uncertain"),
            fault == FailPoint::DirectorySync
        );
        assert!(Arc::ptr_eq(&snapshot, &owner.active.snapshot()));
        assert_eq!(owner.active.snapshot()["outbound"], "east");
        assert_eq!(owner.state.explicit()["outbound"], "east");
        owner.select("outbound", "east").unwrap();
        drop(owner);
        let owner = SelectionOwner::new(Some(&path)).unwrap();
        assert_eq!(owner.state.explicit()["outbound"], "east");
    }
    fn selected_east(path: &Path) -> SelectionOwner {
        let mut owner = SelectionOwner::new(Some(path)).unwrap();
        owner
            .activate(owner.prepare(definitions("east")).unwrap())
            .unwrap();
        owner.select("outbound", "east").unwrap();
        owner
    }
}
