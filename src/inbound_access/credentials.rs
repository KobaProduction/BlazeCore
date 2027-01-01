//! Validates managed credentials and prepares protocol-specific authentication material.
use super::Identity;
use std::sync::Arc;

use blazecore_domain::inbound_access::{Change, Credential, Grant, MAX_CREDENTIALS, Subject};
use uuid::{Uuid, Variant};

use super::{
    MAX_VMESS_KEYS, PreparedChange, ProtocolKeys, TuicCredential, anytls_key, hysteria2_key,
    naive_key, trojan_key, vless_key, vmess_key,
};

pub(crate) enum GrantChange {
    Upsert(GrantInput),
    Revoke(String),
    Replace(Vec<GrantInput>),
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GrantInput {
    pub subject_id: Option<String>,
    #[serde(default)]
    pub subject: String,
    pub credentials: Vec<CredentialInput>,
    pub expires_at: u64,
}

#[derive(Debug)]
pub(crate) enum PrepareError {
    VmessCapacity,
    InvalidCredential,
}

#[derive(serde::Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum CredentialInput {
    Vless {
        device_id: Option<String>,
        uuid: String,
    },
    Trojan {
        device_id: Option<String>,
        password: String,
    },
    Vmess {
        device_id: Option<String>,
        uuid: String,
    },
    Anytls {
        device_id: Option<String>,
        password: String,
    },
    #[serde(alias = "socks5")]
    Socks(ProxyInput),
    Http(ProxyInput),
    Mixed(ProxyInput),
    Naiveproxy {
        device_id: Option<String>,
        username: String,
        password: String,
    },
    Hysteria2 {
        device_id: Option<String>,
        password: String,
    },
    Tuic {
        device_id: Option<String>,
        uuid: String,
        password: String,
    },
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProxyInput {
    device_id: Option<String>,
    username: String,
    password: String,
}

impl ProxyInput {
    fn key(&self, protocol: &str, subject: Uuid) -> Option<Credential> {
        if uuid_v4(&self.username) == Some(subject) || uuid_v4(&self.password) == Some(subject) {
            return None;
        }
        let valid = (protocol == "socks5" || !self.username.contains(':'))
            && (1..=255).contains(&self.username.len())
            && (1..=255).contains(&self.password.len());
        valid.then(|| super::proxy::username_key(protocol, self.username.as_bytes()))
    }
}

impl CredentialInput {
    fn fields(&mut self) -> (&'static str, &mut Option<String>) {
        match self {
            Self::Socks(p) => ("socks5", &mut p.device_id),
            Self::Http(p) => ("http", &mut p.device_id),
            Self::Mixed(p) => ("mixed", &mut p.device_id),
            Self::Vless { device_id, .. } => ("vless", device_id),
            Self::Vmess { device_id, .. } => ("vmess", device_id),
            Self::Trojan { device_id, .. } => ("trojan", device_id),
            Self::Anytls { device_id, .. } => ("anytls", device_id),
            Self::Naiveproxy { device_id, .. } => ("naiveproxy", device_id),
            Self::Hysteria2 { device_id, .. } => ("hysteria2", device_id),
            Self::Tuic { device_id, .. } => ("tuic", device_id),
        }
    }

    fn identity(&mut self, subject_id: &str) -> Option<Identity> {
        let (protocol, device) = self.fields();
        let device_id = device.take();
        let proxy_password = match self {
            Self::Socks(p) | Self::Http(p) | Self::Mixed(p) => Some(super::proxy::password_key(
                p.username.as_bytes(),
                p.password.as_bytes(),
            )),
            _ => None,
        };
        if !device_id.as_deref().is_none_or(crate::traffic::valid_id) {
            return None;
        }
        Some(Identity {
            subject_id: subject_id.into(),
            proxy_password,
            protocol,
            device_id,
        })
    }

    fn exposes(&self, id: &str) -> bool {
        let matches =
            |value: &str| value == id || uuid_v4(id).is_some_and(|v| uuid_v4(value) == Some(v));
        match self {
            Self::Vless { uuid, .. } | Self::Vmess { uuid, .. } => matches(uuid),
            Self::Trojan { password, .. }
            | Self::Anytls { password, .. }
            | Self::Hysteria2 { password, .. } => matches(password),
            Self::Naiveproxy {
                username, password, ..
            } => matches(username) || matches(password),
            Self::Tuic { uuid, password, .. } => matches(uuid) || matches(password),
            Self::Socks(p) | Self::Http(p) | Self::Mixed(p) => {
                matches(&p.username) || matches(&p.password)
            }
        }
    }

    fn bind(mut self, label: &str, subject: Uuid, keys: &mut ProtocolKeys) -> Option<Credential> {
        let identity = self.identity(label)?;
        if self.exposes(label)
            || identity
                .device_id
                .as_deref()
                .is_some_and(|id| self.exposes(id))
        {
            return None;
        }
        let key = self.into_key(subject, keys, identity.protocol)?;
        keys.identities
            .entry(Subject(*subject.as_bytes()))
            .or_default()
            .insert(key, identity);
        Some(key)
    }

    fn into_key(
        self,
        subject: Uuid,
        keys: &mut ProtocolKeys,
        protocol: &str,
    ) -> Option<Credential> {
        match self {
            Self::Vless { uuid, .. } => {
                let credential = uuid_v4(&uuid)?;
                (credential != subject).then(|| vless_key(credential.as_bytes()))
            }
            Self::Trojan { password, .. } => managed_password(&password, subject)
                .then(|| trojan_key(&crate::trojan_handler::create_password_hash(&password))),
            Self::Anytls { password, .. } => managed_password(&password, subject)
                .then(|| anytls_key(&crate::anytls::password_hash(&password))),
            Self::Hysteria2 { password, .. } => {
                managed_password(&password, subject).then(|| hysteria2_key(password.as_bytes()))
            }
            Self::Naiveproxy {
                username, password, ..
            } => naive_credentials(&username, &password, subject),
            Self::Socks(p) | Self::Http(p) | Self::Mixed(p) => p.key(protocol, subject),
            Self::Vmess { uuid, .. } => keys.add_vmess(&uuid, subject),
            Self::Tuic { uuid, password, .. } => keys.add_tuic(&uuid, password, subject),
        }
    }
}
fn naive_credentials(username: &str, password: &str, subject: Uuid) -> Option<Credential> {
    (base64url_characters(username, 32) && managed_password(password, subject))
        .then(|| naive_key(crate::naiveproxy::encode_credentials(username, password).as_bytes()))
}
impl ProtocolKeys {
    fn add_vmess(&mut self, uuid: &str, subject: Uuid) -> Option<Credential> {
        let uuid = uuid_v4(uuid).filter(|uuid| *uuid != subject)?;
        let digest = vmess_key(uuid.as_bytes());
        let key = crate::vmess::inbound_key::InboundKey::new(uuid.as_bytes());
        self.vmess.push((digest, Arc::new(key)));
        Some(digest)
    }

    fn add_tuic(&mut self, uuid: &str, password: String, subject: Uuid) -> Option<Credential> {
        let password = zeroize::Zeroizing::new(password);
        let uuid = uuid_v4(uuid).filter(|uuid| *uuid != subject)?;
        if !managed_password(&password, subject) {
            return None;
        }
        let credential = TuicCredential::new(*uuid.as_bytes(), password);
        let digest = credential.digest();
        self.tuic.push(credential);
        Some(digest)
    }
}

fn managed_password(password: &str, subject: Uuid) -> bool {
    base64url_characters(password, 128) && uuid_v4(password) != Some(subject)
}

fn base64url_characters(value: &str, max_len: usize) -> bool {
    (1..=max_len).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn uuid_v4(value: &str) -> Option<Uuid> {
    let uuid = Uuid::parse_str(value).ok()?;
    (uuid.get_version_num() == 4 && uuid.get_variant() == Variant::RFC4122).then_some(uuid)
}

impl GrantInput {
    fn vmess_count(&self) -> usize {
        self.credentials
            .iter()
            .filter(|key| matches!(key, CredentialInput::Vmess { .. }))
            .count()
    }

    fn labels(&self) -> Option<(Uuid, String)> {
        let subject = uuid_v4(if self.subject.is_empty() {
            self.subject_id.as_deref()?
        } else {
            &self.subject
        })?;
        let label = self
            .subject_id
            .clone()
            .unwrap_or_else(|| subject.to_string());
        crate::traffic::valid_id(&label).then_some((subject, label))
    }

    fn into_grant(self, keys: &mut ProtocolKeys) -> Option<Grant> {
        if !(1..=MAX_CREDENTIALS).contains(&self.credentials.len()) {
            return None;
        }
        let (subject, label) = self.labels()?;
        let credentials = self
            .credentials
            .into_iter()
            .map(|credential| credential.bind(&label, subject, keys))
            .collect::<Option<_>>()?;
        Some(Grant {
            subject: Subject(*subject.as_bytes()),
            credentials,
            expires_at: self.expires_at,
        })
    }
}

impl PreparedChange {
    pub(crate) fn supports_scope(&self, protocol: Option<&str>) -> bool {
        let Some(protocol) = protocol else {
            return false;
        };
        !(protocol == "vless" && matches!(self.change, Change::Upsert(_)))
            && self
                .keys
                .identities
                .values()
                .flat_map(|group| group.values())
                .all(|id| id.protocol == protocol)
    }
}

impl GrantChange {
    fn vmess_count(&self) -> usize {
        match self {
            Self::Upsert(grant) => grant.vmess_count(),
            Self::Revoke(_) => 0,
            Self::Replace(grants) => grants.iter().map(GrantInput::vmess_count).sum(),
        }
    }

    pub(crate) fn prepare(self) -> Result<PreparedChange, PrepareError> {
        if self.vmess_count() > MAX_VMESS_KEYS {
            return Err(PrepareError::VmessCapacity);
        }
        self.prepare_keys().ok_or(PrepareError::InvalidCredential)
    }

    fn prepare_keys(self) -> Option<PreparedChange> {
        let mut keys = ProtocolKeys::default();
        let change = match self {
            Self::Upsert(grant) => Change::Upsert(grant.into_grant(&mut keys)?),
            Self::Revoke(subject) => Change::Revoke(Subject(*uuid_v4(&subject)?.as_bytes())),
            Self::Replace(grants) => Change::Replace(
                grants
                    .into_iter()
                    .map(|grant| grant.into_grant(&mut keys))
                    .collect::<Option<_>>()?,
            ),
        };
        Some(PreparedChange { change, keys })
    }
}
