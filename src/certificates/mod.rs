mod acme;
mod challenge;
mod quic;
mod runtime;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::RwLock;
use rustls::pki_types::pem::PemObject;
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};

use crate::config::input::{
    MAX_NAMED_PEM_BYTES, MAX_PEM_BYTES, NAMED_PEM_LIMIT_MESSAGE, read_pem_file as read_text,
};
use crate::config::{Config, PemExpansionBudget, PemSource, ServerProxyConfig, Transport};

pub(crate) use quic::quic_config;
#[allow(unused_imports)]
pub(crate) use runtime::Registry;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct NamedSource {
    pub certificate_source: String,
    #[serde(flatten)]
    pub source: SourceConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum SourceConfig {
    Files { cert: PathBuf, key: PathBuf },
    Acme(AcmeConfig),
}

impl NamedSource {
    pub(crate) fn validate_file_paths(&self) -> io::Result<()> {
        match &self.source {
            SourceConfig::Files { cert, key } => {
                self.validate("cert", cert)?;
                self.validate("key", key)?;
            }
            SourceConfig::Acme(config) => {
                if let Some(path) = &config.ca_cert {
                    self.validate("ca_cert", path)?;
                }
            }
        }
        Ok(())
    }
    fn validate(&self, field: &str, path: &Path) -> io::Result<()> {
        let value = path.to_string_lossy();
        if value.trim_start().starts_with("-----BEGIN") || value.contains(['\r', '\n']) {
            return Err(invalid(&format!(
                "certificate source {}: {field} requires a file path, not inline material",
                self.certificate_source
            )));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeConfig {
    pub domains: Vec<String>,
    pub directory_url: String,
    pub state_dir: PathBuf,
    /// Exact CA terms URL accepted by the operator, not blanket future acceptance.
    pub terms_of_service: Option<String>,
    #[serde(default)]
    pub contacts: Vec<String>,
    pub challenge: ChallengeConfig,
    #[serde(default)]
    pub ca_cert: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChallengeConfig {
    Http01 { listen: Vec<std::net::SocketAddr> },
    TlsAlpn01,
}

#[derive(Clone, PartialEq, Eq)]
enum Input {
    File(PathBuf),
    Inline(String),
}

impl Input {
    fn read(&self, role: &str) -> io::Result<String> {
        match self {
            Self::File(path) => read_text(path).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("{role} file '{}': {error}", path.display()),
                )
            }),
            Self::Inline(data) => Ok(data.clone()),
        }
    }

    fn location(&self) -> String {
        match self {
            Self::File(path) => format!("file '{}'", path.display()),
            Self::Inline(_) => "inline data".into(),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Spec {
    Files { cert: Input, key: Input },
    Acme(AcmeConfig),
}

pub struct Source {
    name: String,
    spec: Spec,
    trust_digest: Option<Vec<u8>>,
    material: RwLock<Option<Material>>,
    challenges: RwLock<Vec<challenge::Pending>>,
}

impl std::fmt::Debug for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateSource")
            .field("name", &self.name)
            .field("ready", &self.current().is_some())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
struct Material {
    key: Arc<CertifiedKey>,
    not_before: i64,
    not_after: i64,
    digest: Vec<u8>,
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

pub(crate) fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

mod material;

impl Source {
    fn new(name: String, spec: Spec) -> io::Result<Arc<Self>> {
        let trust_digest = match &spec {
            Spec::Files { .. } => None,
            Spec::Acme(config) => config
                .ca_cert
                .as_deref()
                .map(|path| Self::trust_digest(&name, path))
                .transpose()?,
        };
        let source = Arc::new(Self {
            name,
            spec,
            trust_digest,
            material: RwLock::new(None),
            challenges: RwLock::new(Vec::new()),
        });
        source.load_initial()?;
        Ok(source)
    }

    fn load_initial(&self) -> io::Result<()> {
        if matches!(self.spec, Spec::Files { .. }) {
            self.refresh_files().map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!("certificate source {}: {error}", self.name),
                )
            })?;
        }
        Ok(())
    }
    fn trust_digest(name: &str, path: &Path) -> io::Result<Vec<u8>> {
        read_text(path)
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "certificate source {name}, ACME ca_cert '{}': {error}",
                        path.display()
                    ),
                )
            })
            .map(|pem| {
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, pem.as_bytes())
                    .as_ref()
                    .to_vec()
            })
    }
    fn refresh_files(&self) -> io::Result<bool> {
        let Spec::Files { cert, key, .. } = &self.spec else {
            return Ok(false);
        };
        let material = Material::parse(&cert.read("certificate")?, &key.read("private key")?, &[])
            .map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "certificate {} and private key {}: {error}",
                        cert.location(),
                        key.location()
                    ),
                )
            })?;
        Ok(self.publish(material))
    }

    fn publish(&self, material: Material) -> bool {
        let mut current = self.material.write();
        if current
            .as_ref()
            .is_some_and(|old| old.digest == material.digest)
        {
            return false;
        }
        *current = Some(material);
        true
    }

    fn current(&self) -> Option<Arc<CertifiedKey>> {
        let material = self.material.read();
        let material = material.as_ref()?;
        (now() >= material.not_before && now() < material.not_after).then(|| material.key.clone())
    }

    pub(crate) fn snapshot(&self, base: &rustls::ServerConfig) -> Arc<rustls::ServerConfig> {
        let current = self.material.read();
        let current = current
            .as_ref()
            .filter(|material| now() >= material.not_before && now() < material.not_after);
        let mut config = base.clone();
        config.cert_resolver = Arc::new(FixedCertificate(
            current.map(|material| material.key.clone()),
        ));
        config.session_storage = Arc::new(SessionCache {
            generation: current.map(|material| (material.digest.clone(), material.not_after)),
            inner: base.session_storage.clone(),
        });
        Arc::new(config)
    }

    pub(crate) fn challenge_config(&self, sni: Option<&str>) -> Option<Arc<rustls::ServerConfig>> {
        let sni = sni?;
        self.challenges.read().iter().find_map(|pending| {
            if pending.domain.eq_ignore_ascii_case(sni)
                && pending.expires > std::time::Instant::now()
            {
                pending.tls.clone()
            } else {
                None
            }
        })
    }
}

impl rustls::server::ResolvesServerCert for Source {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current()
    }
}

#[derive(Debug)]
struct FixedCertificate(Option<Arc<CertifiedKey>>);

impl rustls::server::ResolvesServerCert for FixedCertificate {
    fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.clone()
    }
}

#[derive(Debug)]
struct SessionCache {
    generation: Option<(Vec<u8>, i64)>,
    inner: Arc<dyn rustls::server::StoresServerSessions>,
}

impl SessionCache {
    fn key(&self, key: &[u8]) -> Option<Vec<u8>> {
        let (digest, expires) = self.generation.as_ref()?;
        if now() >= *expires {
            return None;
        }
        let mut combined = digest.clone();
        combined.extend_from_slice(key);
        Some(combined)
    }
}

impl rustls::server::StoresServerSessions for SessionCache {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        self.key(&key).is_some_and(|key| self.inner.put(key, value))
    }
    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.inner.get(&self.key(key)?)
    }
    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.inner.take(&self.key(key)?)
    }
    fn can_cache(&self) -> bool {
        self.key(&[]).is_some() && self.inner.can_cache()
    }
}

mod bindings;
mod configuration;
use bindings::visit_resolved;
pub(crate) use configuration::configure;
