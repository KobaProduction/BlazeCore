use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::OnceLock;

use rustls::pki_types::pem::PemObject;
use rustls::time_provider::{DefaultTimeProvider, TimeProvider};

use crate::address::NetLocation;
use crate::clock::RuntimeClock;
use crate::config::{ResolvedTlsClientConfig, TlsKeyExchangeGroups};

#[cfg(test)]
mod hybrid_tests;

mod server;
pub(crate) use server::{
    ServerTlsIdentity, ServerTlsSettings, try_create_server_config, try_create_server_config_at,
};
mod verification;
pub(crate) use verification::process_fingerprints;
use verification::{DisabledVerifier, ServerFingerprintVerifier};
#[cfg(test)]
mod material_tests;

use std::io;
type ClientBuilder = rustls::ConfigBuilder<rustls::ClientConfig, rustls::WantsVerifier>;
type VerifiedClient = rustls::ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert>;

/// Clock and optional trust roots supplied when composing outbound stream TLS.
#[derive(Clone, Copy)]
pub(crate) struct ClientTls<'a> {
    clock: &'a Arc<RuntimeClock>,
    roots: Option<&'a Arc<rustls::RootCertStore>>,
}

impl<'a> ClientTls<'a> {
    pub(crate) fn new(
        clock: &'a Arc<RuntimeClock>,
        roots: Option<&'a Arc<rustls::RootCertStore>>,
    ) -> Self {
        Self { clock, roots }
    }

    pub(crate) fn clock(self) -> &'a Arc<RuntimeClock> {
        self.clock
    }

    pub(crate) fn with_default_roots(self) -> Self {
        Self::new(self.clock, None)
    }

    pub(crate) fn prepare(
        self,
        tls: &ResolvedTlsClientConfig,
        hop: &NetLocation,
        sni: Option<String>,
        alpn_protocols: Vec<String>,
    ) -> std::io::Result<PreparedClientTls> {
        let settings = ClientTlsSettings::from_tls(tls, alpn_protocols, sni.is_some());
        let mut config = try_create_client_config_with_roots_at(
            settings,
            self.clock.time_provider(),
            self.roots,
        )?;
        if let Some(fingerprint) = tls.fingerprint {
            fingerprint.apply(&mut config);
        }
        Ok(PreparedClientTls {
            config: Arc::new(config),
            name: tls_verification_name(sni, hop)?,
            buffer_size: tls.tls_buffer_size,
        })
    }
}

pub(crate) struct PreparedClientTls {
    pub(crate) config: Arc<rustls::ClientConfig>,
    pub(crate) name: rustls::pki_types::ServerName<'static>,
    pub(crate) buffer_size: Option<usize>,
}

pub(crate) fn tls_verification_name(
    sni: Option<String>,
    hop: &NetLocation,
) -> std::io::Result<rustls::pki_types::ServerName<'static>> {
    let identity = sni.unwrap_or_else(|| hop.address().to_string());
    rustls::pki_types::ServerName::try_from(identity).map_err(std::io::Error::other)
}

pub(crate) fn try_create_client_config(
    settings: ClientTlsSettings<'_>,
) -> io::Result<rustls::ClientConfig> {
    try_create_client_config_at(settings, Arc::new(DefaultTimeProvider))
}
type ClientKeyAndCert = (Vec<u8>, Vec<u8>);

pub(crate) struct ClientTlsSettings<'a> {
    pub(crate) verify_webpki: bool,
    pub(crate) server_fingerprints: Vec<String>,
    pub(crate) alpn_protocols: Vec<String>,
    pub(crate) enable_sni: bool,
    pub(crate) client_key_and_cert: Option<ClientKeyAndCert>,
    pub(crate) tls13_only: bool,
    pub(crate) key_exchange_groups: &'a TlsKeyExchangeGroups,
}

impl<'a> ClientTlsSettings<'a> {
    fn from_tls(
        tls: &'a ResolvedTlsClientConfig,
        alpn_protocols: Vec<String>,
        enable_sni: bool,
    ) -> Self {
        let client_key_and_cert = tls
            .key
            .as_deref()
            .zip(tls.cert.as_deref())
            .map(|(key, cert)| (key.as_bytes().to_vec(), cert.as_bytes().to_vec()));
        Self {
            verify_webpki: tls.verify,
            server_fingerprints: tls.server_fingerprints.clone().into_vec(),
            alpn_protocols,
            enable_sni,
            client_key_and_cert,
            tls13_only: false,
            key_exchange_groups: &tls.key_exchange_groups,
        }
    }
    fn builder(&self, time: Arc<dyn TimeProvider>) -> io::Result<ClientBuilder> {
        let key_exchange_groups = self.key_exchange_groups;
        let builder = rustls::ClientConfig::builder_with_details(
            crypto_provider_with_groups(key_exchange_groups),
            time,
        );
        if self.tls13_only || key_exchange_groups.requires_hybrid() {
            builder.with_protocol_versions(&[&rustls::version::TLS13])
        } else {
            builder.with_safe_default_protocol_versions()
        }
        .map_err(std::io::Error::other)
    }
    fn verify(
        &self,
        builder: ClientBuilder,
        roots: Option<&Arc<rustls::RootCertStore>>,
    ) -> io::Result<VerifiedClient> {
        let webpki = self
            .verify_webpki
            .then(|| server_verifier(roots))
            .transpose()?;
        if self.server_fingerprints.is_empty() {
            return Ok(match webpki {
                Some(verifier) => builder.with_webpki_verifier(verifier),
                None => builder
                    .dangerous()
                    .with_custom_certificate_verifier(get_disabled_verifier()),
            });
        }
        let verifier = ServerFingerprintVerifier {
            supported_algs: get_supported_algorithms(),
            server_fingerprints: process_fingerprints(&self.server_fingerprints)?,
            webpki_verifier: webpki,
        };
        Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier)))
    }
}
fn server_verifier(
    roots: Option<&Arc<rustls::RootCertStore>>,
) -> io::Result<Arc<rustls::client::WebPkiServerVerifier>> {
    rustls::client::WebPkiServerVerifier::builder_with_provider(
        roots.cloned().unwrap_or_else(get_root_cert_store),
        get_crypto_provider(),
    )
    .build()
    .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))
}
pub(crate) fn try_create_client_config_at(
    settings: ClientTlsSettings<'_>,
    time: Arc<dyn TimeProvider>,
) -> std::io::Result<rustls::ClientConfig> {
    try_create_client_config_with_roots_at(settings, time, None)
}

fn try_create_client_config_with_roots_at(
    settings: ClientTlsSettings<'_>,
    time: Arc<dyn TimeProvider>,
    roots: Option<&Arc<rustls::RootCertStore>>,
) -> std::io::Result<rustls::ClientConfig> {
    let builder = settings.builder(time)?;
    let verified = settings.verify(builder, roots)?;
    let mut config = authenticate(verified, settings.client_key_and_cert)?;
    config.alpn_protocols = encode_alpn(&settings.alpn_protocols);
    config.enable_sni = settings.enable_sni;
    if settings.key_exchange_groups.requires_hybrid() {
        config.enable_early_data = false;
    }
    Ok(config)
}
fn authenticate(
    builder: VerifiedClient,
    client_key_and_cert: Option<ClientKeyAndCert>,
) -> io::Result<rustls::ClientConfig> {
    let Some((key_bytes, cert_bytes)) = client_key_and_cert else {
        return Ok(builder.with_no_client_auth());
    };
    // Parse all certificates from the PEM file (client cert + intermediates if any)
    let certs: Vec<_> = rustls::pki_types::CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(std::io::Error::other)?;

    let privkey = rustls::pki_types::PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(std::io::Error::other)?;
    builder
        .with_client_auth_cert(certs, privkey)
        .map_err(std::io::Error::other)
}
fn encode_alpn(protocols: &[String]) -> Vec<Vec<u8>> {
    protocols.iter().map(|s| s.as_bytes().to_vec()).collect()
}
fn get_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    static INSTANCE: OnceLock<Arc<rustls::crypto::CryptoProvider>> = OnceLock::new();
    INSTANCE
        .get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .clone()
}

fn get_supported_algorithms() -> rustls::crypto::WebPkiSupportedAlgorithms {
    get_crypto_provider().signature_verification_algorithms
}

fn crypto_provider_with_groups(
    groups: &TlsKeyExchangeGroups,
) -> Arc<rustls::crypto::CryptoProvider> {
    let Some(groups) = groups.groups() else {
        return get_crypto_provider();
    };
    let mut provider = (*get_crypto_provider()).clone();
    provider.kx_groups = groups.iter().map(|group| group.rustls_group()).collect();
    Arc::new(provider)
}

fn get_disabled_verifier() -> Arc<DisabledVerifier> {
    static INSTANCE: OnceLock<Arc<DisabledVerifier>> = OnceLock::new();
    INSTANCE
        .get_or_init(|| {
            Arc::new(DisabledVerifier {
                supported_algs: get_supported_algorithms(),
            })
        })
        .clone()
}

fn get_root_cert_store() -> Arc<rustls::RootCertStore> {
    #[cfg(test)]
    if let Some(roots) = TEST_ROOTS.with_borrow(Clone::clone) {
        return roots;
    }
    static INSTANCE: OnceLock<Arc<rustls::RootCertStore>> = OnceLock::new();
    INSTANCE
        .get_or_init(|| {
            let root_store = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            Arc::new(root_store)
        })
        .clone()
}

#[cfg(test)]
thread_local! {
    static TEST_ROOTS: std::cell::RefCell<Option<Arc<rustls::RootCertStore>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn with_test_roots<T>(roots: rustls::RootCertStore, build: impl FnOnce() -> T) -> T {
    struct Restore(Option<Arc<rustls::RootCertStore>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_ROOTS.set(self.0.take());
        }
    }
    let _restore = Restore(TEST_ROOTS.replace(Some(Arc::new(roots))));
    build()
}

/// Creates a simple TLS ClientConfig with root CA verification.
/// Used by hickory-resolver for DoT/DoH connections.
#[cfg(test)]
pub fn create_dns_client_config() -> rustls::ClientConfig {
    create_dns_client_config_at(Arc::new(DefaultTimeProvider))
}

pub(crate) fn create_dns_client_config_at(time: Arc<dyn TimeProvider>) -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_details(get_crypto_provider(), time)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates((*get_root_cert_store()).clone())
        .with_no_client_auth()
}
