//! Process-local adapter for managed inbound grants and traffic accounting.
mod accounting;
pub(crate) use accounting::{Accounting, Attribution};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{Context, SHA256};
use blazecore_domain::inbound_access::{Change, Credential, Directory, Grant, Subject};
use parking_lot::Mutex;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::atomic::AtomicU64;
use crate::tcp::tcp_handler::TcpServerSetupResult;
use crate::vmess::inbound_key::InboundKey;

mod credentials;
pub(crate) mod proxy;
mod scoped;
mod tuic;
#[cfg(test)]
use credentials::CredentialInput;
pub(crate) use credentials::{GrantChange, GrantInput, PrepareError};
use scoped::AccessLimits;
pub(crate) use scoped::ScopedInboundAccess;
pub(crate) use tuic::TuicCredential;

const SESSION_LIMIT: usize = 64;
const MAX_VMESS_KEYS: usize = 256;

pub(crate) type VmessKeys = Vec<(Credential, Arc<InboundKey>)>;

#[derive(Default)]
struct ProtocolKeys {
    identities: BTreeMap<Subject, Identities>,
    vmess: VmessKeys,
    tuic: Vec<TuicCredential>,
}

pub(crate) struct PreparedChange {
    change: Change,
    keys: ProtocolKeys,
}

pub(crate) struct InboundAccess {
    pub(crate) traffic: Arc<crate::traffic::Registry>,
    epoch: Arc<str>,
    pub(crate) scope_protocol: Option<&'static str>,
    state: Mutex<State>,
    limits: Arc<AccessLimits>,
    vmess_probes: Arc<Semaphore>,
}

#[derive(Default)]
struct State {
    directory: Directory,
    accounts: BTreeMap<Subject, Account>,
    vmess_keys: Arc<VmessKeys>,
    tuic_keys: tuic::TuicKeys,
    account_slots: Option<OwnedSemaphorePermit>,
    retired: bool,
}

type Identities = BTreeMap<Credential, Identity>;

#[derive(Clone, PartialEq, Eq)]
struct Identity {
    subject_id: String,
    protocol: &'static str,
    device_id: Option<String>,
    proxy_password: Option<Credential>,
}

struct Account {
    identities: Identities,
    accounting: Arc<Accounting>,
    permits: Arc<Semaphore>,
    subject_permits: Arc<Semaphore>,
    lease: Option<Lease>,
}

struct Lease {
    deadline: watch::Sender<Instant>,
    expires_at: u64,
    revoked: CancellationToken,
}

pub struct AccessSession {
    accounting: Arc<Attribution>,
    _permits: Option<(OwnedSemaphorePermit, OwnedSemaphorePermit)>,
}

tokio::task_local! {
    static ACCOUNTING: Option<Arc<Attribution>>;
}

pub(crate) fn accounting() -> Option<Arc<Attribution>> {
    ACCOUNTING.try_with(Clone::clone).ok().flatten()
}

pub(crate) fn inherit_accounting<F: Future>(future: F) -> impl Future<Output = F::Output> {
    ACCOUNTING.scope(accounting(), future)
}

impl AccessSession {
    pub(crate) async fn run<T>(self, work: impl Future<Output = io::Result<T>>) -> io::Result<T> {
        let accounting = self.accounting.clone();
        ACCOUNTING.scope(Some(accounting), self.guard(work)).await
    }

    pub(crate) async fn guard<T>(
        &self,
        work: impl Future<Output = io::Result<T>>,
    ) -> io::Result<T> {
        let Some(mut deadline) = self.accounting.deadline.clone() else {
            return tokio::select! {
                biased;
                _ = self.accounting.revoked.cancelled() => Err(access_ended()),
                result = work => result,
            };
        };
        tokio::pin!(work);
        loop {
            let current = *deadline.borrow_and_update();
            tokio::select! {
                biased;
                _ = self.accounting.revoked.cancelled() => return Err(access_ended()),
                _changed = deadline.changed() => { _changed.map_err(|_| access_ended())?; }
                _ = tokio::time::sleep_until(current) => return Err(access_ended()),
                _result = &mut work => return _result,
            }
        }
    }
}

fn access_ended() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "inbound access ended")
}

pub(crate) async fn authenticated_setup(
    session: Option<AccessSession>,
    setup: impl Future<Output = io::Result<TcpServerSetupResult>>,
) -> io::Result<TcpServerSetupResult> {
    match session {
        Some(session) => {
            let result = session.guard(setup).await?;
            Ok(TcpServerSetupResult::Authorized(Box::new((
                session, result,
            ))))
        }
        None => setup.await,
    }
}

#[derive(Debug)]
pub(crate) enum ApplyError {
    WrongEpoch,
    Clock,
    VmessCapacity,
    Change(blazecore_domain::inbound_access::Error),
}

pub(crate) struct Receipt<'a> {
    pub epoch: &'a str,
    pub revision: u64,
    pub replay: bool,
}

pub(crate) struct Snapshot<'a> {
    pub epoch: &'a str,
    pub revision: u64,
    pub subjects: Vec<SubjectSnapshot>,
}

pub(crate) struct SubjectSnapshot {
    pub subject: Subject,
    pub expires_at: Option<u64>,
    pub active_sessions: usize,
    pub upload: u64,
    pub download: u64,
}

impl Default for InboundAccess {
    fn default() -> Self {
        Self {
            epoch: crate::uuid_util::generate_uuid().into(),
            scope_protocol: None,
            traffic: Arc::default(),
            state: Mutex::new(State::default()),
            limits: Arc::new(AccessLimits::default()),
            vmess_probes: Arc::new(Semaphore::new(16)),
        }
    }
}

impl InboundAccess {
    pub(crate) fn epoch(&self) -> &str {
        &self.epoch
    }

    pub(crate) fn vmess_candidates(
        &self,
    ) -> Option<(tokio::sync::SemaphorePermit<'_>, Arc<VmessKeys>)> {
        let permit = self.vmess_probes.try_acquire().ok()?;
        Some((permit, self.state.lock().vmess_keys.clone()))
    }

    pub(crate) fn login(&self, credential: Credential) -> Option<AccessSession> {
        self.authenticate(credential, None)
    }

    fn authenticate(
        &self,
        credential: Credential,
        proxy: Option<(Credential, &'static str)>,
    ) -> Option<AccessSession> {
        let state = self.state.lock();
        let grant = state.directory.lookup(credential)?;
        let account = state.accounts.get(&grant.subject)?;
        let lease = account.lease.as_ref()?;
        if Instant::now() >= *lease.deadline.borrow() {
            return None;
        }
        let identity = account.identities.get(&credential).cloned();
        let identity = proxy::verify(identity, proxy)?;
        account.session(lease, identity)
    }

    pub(crate) fn apply(
        &self,
        epoch: &str,
        revision: u64,
        fingerprint: [u8; 32],
        change: PreparedChange,
    ) -> Result<Receipt<'_>, ApplyError> {
        if epoch != self.epoch.as_ref() {
            return Err(ApplyError::WrongEpoch);
        }
        let mut state = self.state.lock();
        if state.retired {
            return Err(ApplyError::WrongEpoch);
        }
        let clock = Clock::read().ok_or(ApplyError::Clock)?;
        let applied = state.apply(revision, fingerprint, change, clock, &self.limits)?;
        Ok(Receipt {
            epoch: &self.epoch,
            revision: applied.revision,
            replay: applied.replay,
        })
    }

    pub(crate) fn snapshot(&self) -> Snapshot<'_> {
        self.snapshot_matching(false)
    }

    pub(crate) fn active_snapshot(&self) -> Snapshot<'_> {
        self.snapshot_matching(true)
    }

    fn snapshot_matching(&self, active_only: bool) -> Snapshot<'_> {
        let state = self.state.lock();
        let now = active_only.then(Instant::now);
        let subjects = state
            .accounts
            .iter()
            .filter(|(_, account)| now.is_none_or(|now| account.active_at(now)))
            .map(|(subject, account)| {
                account.snapshot(
                    state
                        .directory
                        .grant(*subject)
                        .map(|grant| grant.expires_at),
                )
            })
            .collect();
        Snapshot {
            epoch: &self.epoch,
            revision: state.directory.revision(),
            subjects,
        }
    }
}

impl State {
    fn apply(
        &mut self,
        revision: u64,
        fingerprint: [u8; 32],
        prepared: PreparedChange,
        clock: Clock,
        limits: &AccessLimits,
    ) -> Result<blazecore_domain::inbound_access::Applied, ApplyError> {
        let PreparedChange { change, keys } = prepared;
        if revision != self.directory.revision() {
            return self
                .directory
                .apply(revision, fingerprint, change, clock.wall.as_secs())
                .map_err(ApplyError::Change);
        }
        let subjects = granted_subjects(&change);
        let slots = limits.reserve_accounts(self.check_capacity(&subjects)?)?;
        let vmess = self.updated_vmess_keys(&change, keys.vmess)?;
        let tuic = self.updated_tuic_keys(&change, keys.tuic)?;
        let applied = self
            .directory
            .apply(revision, fingerprint, change, clock.wall.as_secs())
            .map_err(ApplyError::Change)?;
        self.vmess_keys = vmess;
        self.tuic_keys = tuic;
        self.revoke(&applied.invalidated);
        self.refresh_accounts(subjects, keys.identities, clock, limits, slots);
        Ok(applied)
    }
    fn revoke(&mut self, invalidated: &[Subject]) {
        for subject in invalidated {
            if let Some(lease) = self
                .accounts
                .get_mut(subject)
                .and_then(|account| account.lease.take())
            {
                lease.revoked.cancel();
            }
        }
    }
    fn refresh_accounts(
        &mut self,
        subjects: BTreeSet<Subject>,
        mut identities: BTreeMap<Subject, Identities>,
        clock: Clock,
        limits: &AccessLimits,
        slots: OwnedSemaphorePermit,
    ) {
        self.retain_slots(slots);
        for subject in subjects {
            let grant = self.directory.grant(subject).expect("applied grant");
            let account = self
                .accounts
                .entry(subject)
                .or_insert_with(|| Account::new(subject, limits));
            account.identify(identities.remove(&subject).unwrap_or_default());
            account.refresh_lease(grant.expires_at, clock);
        }
    }

    fn updated_vmess_keys(
        &self,
        change: &Change,
        mut incoming: VmessKeys,
    ) -> Result<Arc<VmessKeys>, ApplyError> {
        if incoming.is_empty() && self.vmess_keys.is_empty() {
            return Ok(self.vmess_keys.clone());
        }
        match change {
            Change::Replace(_) => {}
            Change::Upsert(Grant { subject, .. }) | Change::Revoke(subject) => {
                self.retain_vmess(&mut incoming, *subject);
            }
        }
        if incoming.len() > MAX_VMESS_KEYS {
            return Err(ApplyError::VmessCapacity);
        }
        Ok(Arc::new(incoming))
    }
    fn retain_vmess(&self, incoming: &mut VmessKeys, subject: Subject) {
        incoming.extend(
            self.vmess_keys
                .iter()
                .filter(|(key, _)| {
                    self.directory
                        .lookup(*key)
                        .is_some_and(|grant| grant.subject != subject)
                })
                .cloned(),
        );
    }
}

fn granted_subjects(change: &Change) -> BTreeSet<Subject> {
    match change {
        Change::Upsert(grant) => [grant.subject].into(),
        Change::Replace(grants) => grants.iter().map(|grant| grant.subject).collect(),
        Change::Revoke(_) => BTreeSet::new(),
    }
}

impl Account {
    fn new(subject: Subject, limits: &AccessLimits) -> Self {
        Self {
            identities: Identities::default(),
            accounting: Arc::new(Accounting {
                subject,
                upload: AtomicU64::new(0),
                download: AtomicU64::new(0),
            }),
            permits: Arc::new(Semaphore::new(SESSION_LIMIT)),
            subject_permits: limits.subject_sessions(subject),
            lease: None,
        }
    }

    fn identify(&mut self, identities: Identities) {
        if self.identities != identities {
            if let Some(old) = self.lease.take() {
                old.revoked.cancel();
            }
            self.identities = identities;
        }
    }

    fn refresh_lease(&mut self, expires_at: u64, clock: Clock) {
        if let Some(lease) = self.lease.as_mut()
            && *lease.deadline.borrow() > clock.monotonic
        {
            if lease.expires_at != expires_at {
                lease.deadline.send_replace(clock.deadline(expires_at));
                lease.expires_at = expires_at;
            }
            return;
        }
        if let Some(old) = &self.lease {
            old.revoked.cancel();
        }
        self.lease = Some(Lease {
            deadline: watch::channel(clock.deadline(expires_at)).0,
            expires_at,
            revoked: CancellationToken::new(),
        });
    }
}

#[derive(Clone, Copy)]
struct Clock {
    wall: Duration,
    monotonic: Instant,
}

impl Clock {
    fn read() -> Option<Self> {
        Some(Self {
            wall: unix_time()?,
            monotonic: Instant::now(),
        })
    }

    fn deadline(&self, expires_at: u64) -> Instant {
        let remaining = Duration::from_secs(expires_at).saturating_sub(self.wall);
        self.monotonic + remaining
    }
}

fn unix_time() -> Option<Duration> {
    SystemTime::now().duration_since(UNIX_EPOCH).ok()
}

pub(crate) fn vless_key(uuid: &[u8]) -> Credential {
    credential_key(b"vless", &[uuid])
}

pub(crate) fn trojan_key(wire_hash: &[u8]) -> Credential {
    credential_key(b"trojan", &[wire_hash])
}

pub(crate) fn anytls_key(wire_hash: &[u8]) -> Credential {
    credential_key(b"anytls", &[wire_hash])
}

pub(crate) fn naive_key(credential: &[u8]) -> Credential {
    credential_key(b"naiveproxy", &[credential])
}

pub(crate) fn hysteria2_key(password: &[u8]) -> Credential {
    credential_key(b"hysteria2", &[password])
}

pub(crate) fn vmess_key(uuid: &[u8]) -> Credential {
    credential_key(b"vmess", &[uuid])
}

fn credential_key(protocol: &[u8], parts: &[&[u8]]) -> Credential {
    let mut digest = Context::new(&SHA256);
    digest.update(b"blazecore:inbound:v1:");
    digest.update(protocol);
    digest.update(b"\0");
    for part in parts {
        digest.update(part);
    }
    Credential(digest.finish().as_ref().try_into().expect("SHA256 length"))
}

#[cfg(test)]
mod tests;
