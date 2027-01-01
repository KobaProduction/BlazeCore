//! Prepared managed inbound access partitions. Configuration owns the active set.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Weak};

use blazecore_domain::inbound_access::{Error, MAX_SUBJECTS, Subject};
use parking_lot::Mutex;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{Account, ApplyError, InboundAccess, SESSION_LIMIT, State, SubjectSnapshot};

impl State {
    pub(super) fn check_capacity(&self, subjects: &BTreeSet<Subject>) -> Result<usize, ApplyError> {
        let added = subjects
            .iter()
            .filter(|subject| !self.accounts.contains_key(subject))
            .count();
        if self.accounts.len() + added > MAX_SUBJECTS {
            return Err(ApplyError::Change(Error::Capacity));
        }
        Ok(added)
    }

    pub(super) fn retain_slots(&mut self, slots: OwnedSemaphorePermit) {
        if let Some(account_slots) = &mut self.account_slots {
            account_slots.merge(slots);
        } else {
            self.account_slots = Some(slots);
        }
    }
}

impl Account {
    pub(super) fn active_at(&self, now: tokio::time::Instant) -> bool {
        self.lease
            .as_ref()
            .is_some_and(|lease| now < *lease.deadline.borrow())
    }

    pub(super) fn snapshot(&self, expires_at: Option<u64>) -> SubjectSnapshot {
        use std::sync::atomic::Ordering;
        SubjectSnapshot {
            subject: self.accounting.subject(),
            expires_at,
            active_sessions: SESSION_LIMIT - self.permits.available_permits(),
            upload: self.accounting.upload.load(Ordering::Relaxed),
            download: self.accounting.download.load(Ordering::Relaxed),
        }
    }
}

pub(super) struct AccessLimits {
    accounts: Arc<Semaphore>,
    sessions: Mutex<BTreeMap<Subject, Weak<Semaphore>>>,
}

impl Default for AccessLimits {
    fn default() -> Self {
        Self {
            accounts: Arc::new(Semaphore::new(MAX_SUBJECTS)),
            sessions: Mutex::default(),
        }
    }
}

impl AccessLimits {
    pub(super) fn reserve_accounts(
        &self,
        count: usize,
    ) -> Result<OwnedSemaphorePermit, ApplyError> {
        let count = u32::try_from(count).map_err(|_| ApplyError::Change(Error::Capacity))?;
        self.accounts
            .clone()
            .try_acquire_many_owned(count)
            .map_err(|_| ApplyError::Change(Error::Capacity))
    }

    pub(super) fn subject_sessions(&self, subject: Subject) -> Arc<Semaphore> {
        let mut subjects = self.sessions.lock();
        if let Some(permits) = subjects.get(&subject).and_then(Weak::upgrade) {
            return permits;
        }
        if subjects.len() >= MAX_SUBJECTS {
            subjects.retain(|_, permits| permits.strong_count() > 0);
        }
        let permits = Arc::new(Semaphore::new(SESSION_LIMIT));
        subjects.insert(subject, Arc::downgrade(&permits));
        permits
    }
}

#[derive(Clone, Default)]
pub(crate) struct ScopedInboundAccess {
    tags: BTreeMap<String, Arc<InboundAccess>>,
}

impl ScopedInboundAccess {
    /// Build a candidate without mutating its predecessor. Unchanged tags keep their leases.
    #[cfg(test)]
    pub(crate) fn stage<'a>(
        legacy: &InboundAccess,
        previous: Option<&Self>,
        tags: impl IntoIterator<Item = &'a str>,
    ) -> Self {
        Self::stage_bindings(legacy, previous, tags.into_iter().map(|tag| (tag, "vless")))
    }

    pub(crate) fn stage_bindings<'a>(
        legacy: &InboundAccess,
        previous: Option<&Self>,
        tags: impl IntoIterator<Item = (&'a str, &'static str)>,
    ) -> Self {
        let tags = tags
            .into_iter()
            .map(|(tag, protocol)| {
                let prior = previous
                    .and_then(|previous| previous.get(tag))
                    .filter(|prior| {
                        prior.scope_protocol == Some(protocol)
                            && Arc::ptr_eq(&legacy.limits, &prior.limits)
                            && !prior.state.lock().retired
                    });
                let access = prior
                    .cloned()
                    .unwrap_or_else(|| Arc::new(legacy.partition(protocol)));
                (tag.to_owned(), access)
            })
            .collect();
        Self { tags }
    }

    pub(crate) fn get(&self, tag: &str) -> Option<&Arc<InboundAccess>> {
        self.tags.get(tag)
    }

    /// Retire old handles only after rejecting further management writes to the old generation.
    pub(crate) fn retire_replaced_by(&self, current: &Self) {
        for (tag, old) in &self.tags {
            if current.get(tag).is_none_or(|new| !Arc::ptr_eq(old, new)) {
                old.retire_partition();
            }
        }
    }
}

impl InboundAccess {
    fn partition(&self, protocol: &'static str) -> Self {
        Self {
            epoch: self.epoch.clone(),
            scope_protocol: Some(protocol),
            traffic: self.traffic.clone(),
            state: Mutex::new(State::default()),
            limits: self.limits.clone(),
            vmess_probes: self.vmess_probes.clone(),
        }
    }

    fn retire_partition(&self) {
        let mut state = self.state.lock();
        for lease in state
            .accounts
            .values()
            .filter_map(|account| account.lease.as_ref())
        {
            lease.revoked.cancel();
        }
        *state = State {
            retired: true,
            ..State::default()
        };
    }
}
