//! Shared RFC 1929 and HTTP Basic verification. Mixed has one credential namespace.
use super::{
    AccessSession, Accounting, Attribution, Credential, Identity, InboundAccess, Subject,
    credential_key,
};
use crate::config::server::ProxyAuthConfig;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{collections::HashMap, fmt, io, sync::Arc};
use subtle::ConstantTimeEq;
use tokio_util::sync::CancellationToken;

#[derive(Clone)]
pub(crate) struct ProxyAuth {
    namespace: &'static str,
    users: Arc<Users>,
}

enum Users {
    Static(HashMap<Credential, Entry>, CancellationToken),
    Managed(Arc<InboundAccess>),
}

struct Entry {
    password: Credential,
    totals: Arc<Accounting>,
    subject_id: String,
}

impl fmt::Debug for ProxyAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyAuth").finish_non_exhaustive()
    }
}

pub(super) fn username_key(namespace: &str, username: &[u8]) -> Credential {
    credential_key(namespace.as_bytes(), &[username])
}

pub(super) fn password_key(username: &[u8], password: &[u8]) -> Credential {
    credential_key(
        b"proxy-password",
        &[&(username.len() as u64).to_be_bytes(), username, password],
    )
}

pub(super) fn verify(
    mut identity: Option<Identity>,
    proxy: Option<(Credential, &'static str)>,
) -> Option<Option<Identity>> {
    match (identity.as_mut(), proxy) {
        (Some(id), Some((provided, protocol))) => {
            let expected = id.proxy_password.take()?;
            if !bool::from(expected.0.ct_eq(&provided.0)) {
                return None;
            }
            id.protocol = protocol;
        }
        (Some(id), None) if id.proxy_password.is_none() => {}
        (None, None) => {}
        _ => return None,
    }
    Some(identity)
}

impl Entry {
    fn new(username: &[u8], password: &[u8]) -> Self {
        let digest = credential_key(b"proxy-subject", &[username]);
        let subject = Subject(digest.0[..16].try_into().expect("128-bit subject"));
        Self {
            password: password_key(username, password),
            totals: Arc::new(Accounting {
                subject,
                upload: Default::default(),
                download: Default::default(),
            }),
            subject_id: format!("proxy-{}", uuid::Uuid::from_bytes(subject.0).simple()),
        }
    }

    fn session(&self, protocol: &'static str, revoked: &CancellationToken) -> AccessSession {
        let identity = Identity {
            subject_id: self.subject_id.clone(),
            protocol,
            device_id: None,
            proxy_password: None,
        };
        AccessSession {
            _permits: None,
            accounting: Arc::new(Attribution {
                identity: Some(identity),
                totals: self.totals.clone(),
                deadline: None,
                revoked: revoked.clone(),
            }),
        }
    }
}

impl ProxyAuth {
    pub(crate) fn build(
        config: ProxyAuthConfig,
        namespace: &'static str,
        lifetime: &CancellationToken,
        managed: impl FnOnce() -> io::Result<Arc<InboundAccess>>,
    ) -> io::Result<Option<Self>> {
        config.validate(namespace)?;
        let users = if config.managed() {
            Users::Managed(managed()?)
        } else {
            let entries = Self::entries(config, namespace);
            if entries.is_empty() {
                return Ok(None);
            }
            Users::Static(entries, lifetime.clone())
        };
        Ok(Some(Self {
            namespace,
            users: Arc::new(users),
        }))
    }

    fn entries(config: ProxyAuthConfig, namespace: &str) -> HashMap<Credential, Entry> {
        let single = config
            .password
            .map(|pass| (config.username.unwrap_or_default(), pass));
        let list = config
            .users
            .into_iter()
            .flatten()
            .map(|u| (u.username, u.password));
        single
            .into_iter()
            .chain(list)
            .map(|(name, pass)| {
                let key = username_key(namespace, name.as_bytes());
                (key, Entry::new(name.as_bytes(), pass.as_bytes()))
            })
            .collect()
    }

    pub(crate) fn basic(&self, encoded: &[u8]) -> Option<AccessSession> {
        let bytes = zeroize::Zeroizing::new(STANDARD.decode(encoded).ok()?);
        let split = bytes.iter().position(|byte| *byte == b':')?;
        self.login(&bytes[..split], &bytes[split + 1..], "http")
    }

    pub(crate) fn login(
        &self,
        name: &[u8],
        pass: &[u8],
        protocol: &'static str,
    ) -> Option<AccessSession> {
        let key = username_key(self.namespace, name);
        let provided = password_key(name, pass);
        match &*self.users {
            Users::Managed(access) => access.authenticate(key, Some((provided, protocol))),
            Users::Static(entries, revoked) => {
                let entry = entries.get(&key)?;
                let valid = bool::from(entry.password.0.ct_eq(&provided.0));
                (valid && !revoked.is_cancelled()).then(|| entry.session(protocol, revoked))
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn fixture(pair: Option<(String, String)>) -> Option<Self> {
        let (username, password) = pair?;
        let config = ProxyAuthConfig {
            username: Some(username),
            password: Some(password),
            ..Default::default()
        };
        Self::build(config, "http", &CancellationToken::new(), || unreachable!()).unwrap()
    }
}
