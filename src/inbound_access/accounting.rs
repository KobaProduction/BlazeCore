use super::{AccessSession, Account, Identity, Lease, Subject};

impl Account {
    pub(super) fn session(
        &self,
        lease: &Lease,
        identity: Option<Identity>,
    ) -> Option<AccessSession> {
        Some(AccessSession {
            accounting: Arc::new(Attribution {
                totals: self.accounting.clone(),
                identity,
                deadline: Some(lease.deadline.subscribe()),
                revoked: lease.revoked.clone(),
            }),
            _permits: Some((
                self.permits.clone().try_acquire_owned().ok()?,
                self.subject_permits.clone().try_acquire_owned().ok()?,
            )),
        })
    }
}
use crate::atomic::AtomicU64;
use crate::traffic::accumulate;
use std::sync::Arc;

pub(crate) struct Accounting {
    pub(super) subject: Subject,
    pub(super) upload: AtomicU64,
    pub(super) download: AtomicU64,
}

impl std::fmt::Debug for Accounting {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Accounting").finish_non_exhaustive()
    }
}

impl Accounting {
    pub(crate) fn subject(&self) -> Subject {
        self.subject
    }

    pub(crate) fn upload(&self, bytes: usize) {
        accumulate(&self.upload, bytes);
    }

    pub(crate) fn download(&self, bytes: usize) {
        accumulate(&self.download, bytes);
    }
}

pub(crate) struct Attribution {
    pub totals: Arc<Accounting>,
    pub(super) identity: Option<Identity>,
    pub(super) deadline: Option<tokio::sync::watch::Receiver<tokio::time::Instant>>,
    pub(super) revoked: tokio_util::sync::CancellationToken,
}

impl Attribution {
    pub(crate) fn termination(&self) -> Option<&'static str> {
        if self
            .deadline
            .as_ref()
            .is_some_and(|d| tokio::time::Instant::now() >= *d.borrow())
        {
            Some("access_expired")
        } else if self.revoked.is_cancelled() {
            Some("access_revoked")
        } else {
            None
        }
    }

    pub fn dimensions(&self, key: &mut crate::traffic::query::Dimensions) {
        if let Some(identity) = &self.identity {
            key.subject_id = Some(identity.subject_id.clone());
            key.device_id.clone_from(&identity.device_id);
            key.protocol = Some(identity.protocol.into());
        }
    }
}
