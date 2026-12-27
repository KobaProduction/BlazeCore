use blazecore_domain::inbound_access::Error;
use hyper::{Method, Response, StatusCode};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{Body, error, json};
use crate::control::runtime::ControlRuntime;
use crate::inbound_access::{
    ApplyError, CredentialInput, GrantChange, GrantInput, InboundAccess, PrepareError,
    PreparedChange, Receipt, Snapshot, SubjectSnapshot,
};

pub(super) fn route(method: &Method, access: &InboundAccess, body: &[u8]) -> Response<Body> {
    match *method {
        Method::GET => json(StatusCode::OK, &SnapshotResponse::from(access.snapshot())),
        Method::POST => mutate(access, body),
        _ => error(StatusCode::METHOD_NOT_ALLOWED, "use GET or POST"),
    }
}

pub(super) fn scoped_route(
    method: &Method,
    tag: &str,
    runtime: &ControlRuntime,
    body: &[u8],
) -> Response<Body> {
    match *method {
        Method::GET => with_scope(runtime, tag, None, |generation, access| {
            let response = ScopedResponse {
                tag,
                generation,
                inner: SnapshotResponse::from(access.active_snapshot()),
            };
            json(StatusCode::OK, &response)
        }),
        Method::POST => scoped_mutate(runtime, tag, body),
        _ => error(StatusCode::METHOD_NOT_ALLOWED, "use GET or POST"),
    }
}

fn with_scope(
    runtime: &ControlRuntime,
    tag: &str,
    expected: Option<u64>,
    apply: impl FnOnce(u64, &InboundAccess) -> Response<Body>,
) -> Response<Body> {
    match runtime.with_ready_generation(expected, |active| {
        match active.scoped_inbound_access(tag) {
            Some(access) => apply(active.id, access),
            None => error(StatusCode::NOT_FOUND, "managed inbound scope not found"),
        }
    }) {
        Ok(response) => response,
        Err(failure) if failure.kind() == std::io::ErrorKind::WouldBlock => error(
            StatusCode::CONFLICT,
            "active configuration generation changed",
        ),
        Err(_) => error(StatusCode::SERVICE_UNAVAILABLE, "controller is not ready"),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopedMutation {
    epoch: String,
    generation: u64,
    revision: u64,
    change: MutationKind,
}

#[derive(Serialize)]
struct ScopedResponse<'a, T> {
    tag: &'a str,
    generation: u64,
    #[serde(flatten)]
    inner: T,
}

impl ScopedMutation {
    fn parse(body: &[u8]) -> Option<Self> {
        serde_json::from_slice::<Self>(body)
            .ok()
            .filter(|input| scoped_change_supported(&input.change))
    }
}

fn scoped_mutate(runtime: &ControlRuntime, tag: &str, body: &[u8]) -> Response<Body> {
    let Some(input) = ScopedMutation::parse(body) else {
        return error(
            StatusCode::BAD_REQUEST,
            "invalid scoped VLESS access request",
        );
    };
    let (change, fingerprint) = match prepare_change(input.change, body) {
        Ok(prepared) => prepared,
        Err(failure) => return preparation_error(failure),
    };
    let expected = Some(input.generation);
    with_scope(runtime, tag, expected, |generation, access| {
        let receipt = access.apply(&input.epoch, input.revision, fingerprint, change);
        scoped_receipt(tag, generation, receipt)
    })
}

fn scoped_receipt(
    tag: &str,
    generation: u64,
    receipt: Result<Receipt<'_>, ApplyError>,
) -> Response<Body> {
    match receipt {
        Ok(receipt) => json(
            StatusCode::OK,
            &ScopedResponse {
                tag,
                generation,
                inner: MutationResponse::from(receipt),
            },
        ),
        Err(failure) => apply_error(failure),
    }
}

fn scoped_change_supported(change: &MutationKind) -> bool {
    match change {
        MutationKind::Revoke { .. } => true,
        MutationKind::Replace { grants } => grants.iter().all(|grant| {
            grant
                .credentials
                .iter()
                .all(|item| matches!(item, CredentialFields::Vless { .. }))
        }),
        MutationKind::Upsert { .. } => false,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mutation {
    epoch: String,
    revision: u64,
    change: MutationKind,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum MutationKind {
    Upsert { grant: GrantFields },
    Revoke { subject: String },
    Replace { grants: Vec<GrantFields> },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantFields {
    subject: String,
    credentials: Vec<CredentialFields>,
    expires_at: u64,
}

#[derive(Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case", deny_unknown_fields)]
enum CredentialFields {
    Vless { uuid: String },
    Trojan { password: String },
    Vmess { uuid: String },
    Anytls { password: String },
    Naiveproxy { username: String, password: String },
    Hysteria2 { password: String },
    Tuic { uuid: String, password: String },
}

impl From<CredentialFields> for CredentialInput {
    fn from(fields: CredentialFields) -> Self {
        match fields {
            CredentialFields::Vless { uuid } => Self::Vless { uuid },
            CredentialFields::Trojan { password } => Self::Trojan { password },
            CredentialFields::Vmess { uuid } => Self::Vmess { uuid },
            CredentialFields::Anytls { password } => Self::Anytls { password },
            CredentialFields::Naiveproxy { username, password } => {
                Self::Naiveproxy { username, password }
            }
            CredentialFields::Hysteria2 { password } => Self::Hysteria2 { password },
            CredentialFields::Tuic { uuid, password } => Self::Tuic { uuid, password },
        }
    }
}

impl From<GrantFields> for GrantInput {
    fn from(fields: GrantFields) -> Self {
        Self {
            subject: fields.subject,
            credentials: fields.credentials.into_iter().map(Into::into).collect(),
            expires_at: fields.expires_at,
        }
    }
}

impl From<MutationKind> for GrantChange {
    fn from(kind: MutationKind) -> Self {
        match kind {
            MutationKind::Upsert { grant } => Self::Upsert(grant.into()),
            MutationKind::Revoke { subject } => Self::Revoke(subject),
            MutationKind::Replace { grants } => {
                Self::Replace(grants.into_iter().map(Into::into).collect())
            }
        }
    }
}

#[derive(Serialize)]
struct MutationResponse<'a> {
    epoch: &'a str,
    revision: u64,
    replay: bool,
}

impl<'a> From<Receipt<'a>> for MutationResponse<'a> {
    fn from(receipt: Receipt<'a>) -> Self {
        Self {
            epoch: receipt.epoch,
            revision: receipt.revision,
            replay: receipt.replay,
        }
    }
}

#[derive(Serialize)]
struct SnapshotResponse<'a> {
    epoch: &'a str,
    revision: u64,
    subjects: Vec<SubjectResponse>,
}

impl<'a> From<Snapshot<'a>> for SnapshotResponse<'a> {
    fn from(snapshot: Snapshot<'a>) -> Self {
        Self {
            epoch: snapshot.epoch,
            revision: snapshot.revision,
            subjects: snapshot.subjects.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Serialize)]
struct SubjectResponse {
    subject: String,
    expires_at: Option<u64>,
    active_sessions: usize,
    upload: String,
    download: String,
}

impl From<SubjectSnapshot> for SubjectResponse {
    fn from(snapshot: SubjectSnapshot) -> Self {
        Self {
            subject: Uuid::from_bytes(snapshot.subject.0).to_string(),
            expires_at: snapshot.expires_at,
            active_sessions: snapshot.active_sessions,
            upload: snapshot.upload.to_string(),
            download: snapshot.download.to_string(),
        }
    }
}

fn mutate(access: &InboundAccess, body: &[u8]) -> Response<Body> {
    let Ok(input) = serde_json::from_slice::<Mutation>(body) else {
        return error(StatusCode::BAD_REQUEST, "invalid inbound access request");
    };
    let (change, fingerprint) = match prepare_change(input.change, body) {
        Ok(prepared) => prepared,
        Err(failure) => return preparation_error(failure),
    };
    match access.apply(&input.epoch, input.revision, fingerprint, change) {
        Ok(receipt) => json(StatusCode::OK, &MutationResponse::from(receipt)),
        Err(failure) => apply_error(failure),
    }
}

fn prepare_change(
    change: MutationKind,
    body: &[u8],
) -> Result<(PreparedChange, [u8; 32]), PrepareError> {
    let change = GrantChange::from(change).prepare()?;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, body);
    Ok((change, digest.as_ref().try_into().expect("SHA256 length")))
}

fn preparation_error(failure: PrepareError) -> Response<Body> {
    match failure {
        PrepareError::VmessCapacity => apply_error(ApplyError::VmessCapacity),
        PrepareError::InvalidCredential => error(
            StatusCode::BAD_REQUEST,
            "invalid subject or protocol credential",
        ),
    }
}
fn apply_error(failure: ApplyError) -> Response<Body> {
    let (status, message) = match failure {
        ApplyError::WrongEpoch => epoch_conflict(),
        ApplyError::Clock => unavailable(),
        ApplyError::VmessCapacity => (
            StatusCode::INSUFFICIENT_STORAGE,
            "managed VMess credential limit reached",
        ),
        ApplyError::Change(failure) => change_error(failure),
    };
    error(status, message)
}
fn change_error(failure: Error) -> (StatusCode, &'static str) {
    match failure {
        Error::StaleRevision => epoch_conflict(),
        Error::RevisionExhausted => unavailable(),
        Error::Capacity => (
            StatusCode::INSUFFICIENT_STORAGE,
            "inbound subject limit reached",
        ),
        Error::DuplicateSubject | Error::DuplicateCredential => (
            StatusCode::CONFLICT,
            "duplicate inbound subject or credential",
        ),
        Error::InvalidExpiry => (
            StatusCode::BAD_REQUEST,
            "lease expiry must be within the next hour",
        ),
        Error::CredentialCount => (
            StatusCode::BAD_REQUEST,
            "each grant requires one to four credentials",
        ),
    }
}
fn epoch_conflict() -> (StatusCode, &'static str) {
    (
        StatusCode::CONFLICT,
        "inbound access epoch or revision changed",
    )
}
fn unavailable() -> (StatusCode, &'static str) {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "inbound access update unavailable",
    )
}

#[cfg(test)]
mod tests {
    use blazecore_domain::inbound_access::Subject;
    use serde_json::json;

    use super::*;

    #[test]
    fn snapshot_preserves_uuid_and_full_width_decimal_counters() {
        let subject = "a39ed410-a5ee-404a-86a3-b7d9912000b7";
        let snapshot = sample(subject);
        assert_eq!(
            serde_json::to_value(SnapshotResponse::from(snapshot)).unwrap(),
            json!({
                "epoch": "current-epoch",
                "revision": 12,
                "subjects": [{
                    "subject": subject,
                    "expires_at": null,
                    "active_sessions": 1,
                    "upload": "18446744073709551615",
                    "download": "9007199254740993"
                }]
            })
        );
    }

    #[test]
    fn scoped_changes_require_generation_and_authorize_only_vless_replace_or_revoke() {
        let wire =
            |change| json!({"epoch":"fixture", "generation":2, "revision":0, "change":change});
        let empty = wire(json!({"op":"replace", "grants":[]}));
        let mutation = serde_json::from_value::<ScopedMutation>(empty.clone()).unwrap();
        assert_eq!(mutation.generation, 2);
        assert!(scoped_change_supported(&mutation.change));
        let rejected = wire(json!({"op":"replace", "grants":[{
            "subject":"fixture", "expires_at":10,
            "credentials":[{"protocol":"trojan","password":"synthetic"}]
        }]}));
        let rejected = serde_json::from_value::<ScopedMutation>(rejected).unwrap();
        assert!(!scoped_change_supported(&rejected.change));
        assert_generation_required(empty);
    }

    fn assert_generation_required(mut missing_generation: serde_json::Value) {
        missing_generation
            .as_object_mut()
            .unwrap()
            .remove("generation");
        assert!(serde_json::from_value::<ScopedMutation>(missing_generation).is_err());
    }

    fn sample(subject: &str) -> Snapshot<'static> {
        Snapshot {
            epoch: "current-epoch",
            revision: 12,
            subjects: vec![SubjectSnapshot {
                subject: Subject(*Uuid::parse_str(subject).unwrap().as_bytes()),
                expires_at: None,
                active_sessions: 1,
                upload: u64::MAX,
                download: 9_007_199_254_740_993,
            }],
        }
    }
}
