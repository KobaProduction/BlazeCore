use super::verification::ClientFingerprintVerifier;
use super::*;
type ServerBuilder = rustls::ConfigBuilder<rustls::ServerConfig, rustls::server::WantsServerCert>;
type Verifier = Arc<dyn rustls::server::danger::ClientCertVerifier>;

pub(crate) struct ServerTlsIdentity<'a> {
    pub(crate) cert_bytes: &'a [u8],
    pub(crate) key_bytes: &'a [u8],
    pub(crate) source: Option<&'a Arc<crate::certificates::Source>>,
}

pub(crate) struct ServerTlsSettings<'a> {
    pub(crate) ca_cert_bytes: Vec<Vec<u8>>,
    pub(crate) alpn_protocols: &'a [String],
    pub(crate) client_fingerprints: &'a [String],
    pub(crate) key_exchange_groups: &'a TlsKeyExchangeGroups,
}
impl<'a> ServerTlsIdentity<'a> {
    #[cfg(test)]
    pub(crate) fn pem(cert_bytes: &'a [u8], key_bytes: &'a [u8]) -> Self {
        Self {
            cert_bytes,
            key_bytes,
            source: None,
        }
    }
    fn install(self, builder: ServerBuilder) -> io::Result<rustls::ServerConfig> {
        if let Some(source) = self.source {
            return Ok(builder.with_cert_resolver(source.clone()));
        }

        let certs = rustls::pki_types::CertificateDer::pem_slice_iter(self.cert_bytes)
            .collect::<Result<Vec<_>, _>>()
            .map_err(std::io::Error::other)?;
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(self.key_bytes)
            .map_err(std::io::Error::other)?;
        builder
            .with_single_cert(certs, key)
            .map_err(std::io::Error::other)
    }
}
pub(crate) fn try_create_server_config(
    identity: ServerTlsIdentity<'_>,
    settings: ServerTlsSettings<'_>,
) -> io::Result<rustls::ServerConfig> {
    try_create_server_config_at(identity, settings, Arc::new(DefaultTimeProvider))
}
pub(crate) fn try_create_server_config_at(
    identity: ServerTlsIdentity<'_>,
    settings: ServerTlsSettings<'_>,
    time: Arc<dyn TimeProvider>,
) -> io::Result<rustls::ServerConfig> {
    let groups = settings.key_exchange_groups;
    let verifier = client_verifier(settings.ca_cert_bytes, settings.client_fingerprints)?;
    let mut config = identity.install(builder(groups, time, verifier)?)?;
    config.alpn_protocols = encode_alpn(settings.alpn_protocols);

    config.max_fragment_size = None;
    if groups.requires_hybrid() {
        config.max_early_data_size = 0;
        config.send_half_rtt_data = false;
    }
    config.ignore_client_order = true;

    Ok(config)
}

fn builder(
    key_exchange_groups: &TlsKeyExchangeGroups,
    time: Arc<dyn TimeProvider>,
    verifier: Option<Verifier>,
) -> io::Result<ServerBuilder> {
    let builder = rustls::ServerConfig::builder_with_details(
        crypto_provider_with_groups(key_exchange_groups),
        time,
    );
    let builder = if key_exchange_groups.requires_hybrid() {
        builder.with_protocol_versions(&[&rustls::version::TLS13])
    } else {
        builder.with_safe_default_protocol_versions()
    }
    .map_err(std::io::Error::other)?;
    Ok(match verifier {
        None => builder.with_no_client_auth(),
        Some(verifier) => builder.with_client_cert_verifier(verifier),
    })
}
fn client_verifier(
    ca: Vec<Vec<u8>>,
    client_fingerprints: &[String],
) -> io::Result<Option<Verifier>> {
    let webpki_verifier = authority(ca)?;
    // Always wraps in ClientFingerprintVerifier even for CA-only auth, because
    // WebPkiClientVerifier's root_hint_subjects() leaks CA names to unauthenticated clients.
    if client_fingerprints.is_empty() && webpki_verifier.is_none() {
        return Ok(None);
    }
    Ok(Some(Arc::new(ClientFingerprintVerifier {
        supported_algs: get_supported_algorithms(),
        webpki_verifier,
        client_fingerprints: process_fingerprints(client_fingerprints)?,
    })))
}
fn authority(ca_cert_bytes: Vec<Vec<u8>>) -> io::Result<Option<Verifier>> {
    if ca_cert_bytes.is_empty() {
        return Ok(None);
    }
    let mut store = rustls::RootCertStore::empty();
    for ca_cert in ca_cert_bytes.into_iter() {
        let ca_cert = rustls::pki_types::CertificateDer::from_pem_slice(&ca_cert)
            .map_err(std::io::Error::other)?
            .into_owned();
        store.add(ca_cert).map_err(std::io::Error::other)?;
    }
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(store),
        get_crypto_provider(),
    )
    .build()
    .map_err(std::io::Error::other)?;
    Ok(Some(verifier))
}
#[cfg(test)]
impl<'a> ServerTlsSettings<'a> {
    pub(crate) fn new(groups: &'a TlsKeyExchangeGroups) -> Self {
        Self {
            ca_cert_bytes: vec![],
            alpn_protocols: &[],
            client_fingerprints: &[],
            key_exchange_groups: groups,
        }
    }
}
