use super::{Identity, Subject};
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
}

impl Attribution {
    pub fn dimensions(&self, key: &mut crate::traffic::query::Dimensions) {
        if let Some(identity) = &self.identity {
            key.subject_id = Some(identity.subject_id.clone());
            key.device_id.clone_from(&identity.device_id);
            key.protocol = Some(identity.protocol.into());
        }
    }
}
