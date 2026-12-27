use super::*;
use serde_json::Value;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[serde(bound(deserialize = "P: Deserialize<'de>, R: Deserialize<'de>, H: Deserialize<'de>"))]
pub struct ShadowTlsServerRecord<P, R, H> {
    pub password: String,
    pub handshake: H,
    pub protocol: P,
    #[serde(alias = "override_rule", default)]
    pub override_rules: NoneOrSome<R>,
}

pub type ShadowTlsServerConfig = ShadowTlsServerRecord<
    ServerProxyConfig,
    ConfigSelection<RuleConfig>,
    ShadowTlsServerHandshakeConfig,
>;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowTlsLocalHandshake {
    pub cert: String,
    pub key: String,
    #[serde(
        alias = "alpn_protocol",
        default,
        skip_serializing_if = "NoneOrSome::is_unspecified"
    )]
    pub alpn_protocols: NoneOrSome<String>,
    #[serde(
        alias = "client_ca_cert",
        default,
        skip_serializing_if = "NoneOrSome::is_unspecified"
    )]
    pub client_ca_certs: NoneOrSome<String>,
    #[serde(
        alias = "client_fingerprint",
        default,
        skip_serializing_if = "NoneOrSome::is_unspecified"
    )]
    pub client_fingerprints: NoneOrSome<String>,
}

#[derive(Debug, Clone)]
pub struct ShadowTlsRemoteHandshakeRecord<H> {
    pub address: NetLocation,
    /// Ordered chain of proxy hops for reaching the remote handshake server.
    /// Guaranteed to be non-empty - if not specified, defaults to a single direct hop.
    pub client_chain: OneOrSome<H>,
}

pub type ShadowTlsRemoteHandshake = ShadowTlsRemoteHandshakeRecord<ClientChainHop>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShadowTlsRemoteHandshakeTemp {
    address: NetLocation,
    /// Legacy field - will be converted to client_chain
    #[serde(alias = "client_proxy", default)]
    client_proxies: NoneOrSome<ConfigSelection<ClientConfig>>,
    /// New field
    #[serde(default)]
    client_chain: NoneOrSome<ClientChainHop>,
}

impl<'de> Deserialize<'de> for ShadowTlsRemoteHandshake {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;
        let temp = ShadowTlsRemoteHandshakeTemp::deserialize(deserializer)?;
        if !temp.client_proxies.is_empty() && !temp.client_chain.is_empty() {
            return Err(D::Error::custom(
                "cannot specify both 'client_proxies' and 'client_chain' in ShadowTLS remote handshake. \
                 'client_proxies' is deprecated - please use 'client_chain' instead.",
            ));
        }
        let client_chain = if !temp.client_proxies.is_empty() {
            legacy_chain(temp.client_proxies)
        } else {
            handshake_chain(temp.client_chain)
        };
        Ok(ShadowTlsRemoteHandshake {
            address: temp.address,
            client_chain,
        })
    }
}

fn legacy_chain(proxies: NoneOrSome<ConfigSelection<ClientConfig>>) -> OneOrSome<ClientChainHop> {
    log::warn!(
        "client_proxy/client_proxies in ShadowTLS remote handshake is deprecated; use client_chain. \
                 Preserve a proxy list's alternatives with [{{pool: [a, b]}}]; \
                 a bare [a, b] specifies sequential hops."
    );

    // Convert to client_chain format:
    // - Single proxy -> Single hop
    // - Multiple proxies -> Pool hop
    let proxy_list = proxies.into_vec();
    if proxy_list.len() == 1 {
        let selection = proxy_list.into_iter().next().unwrap();
        OneOrSome::One(ClientChainHop::Single(selection))
    } else {
        // Multiple client_proxies entries mean a pool
        let selections: Vec<ConfigSelection<ClientConfig>> = proxy_list;
        OneOrSome::One(ClientChainHop::Pool(OneOrSome::Some(selections)))
    }
}
fn handshake_chain(chain: NoneOrSome<ClientChainHop>) -> OneOrSome<ClientChainHop> {
    let mut hops = chain.into_vec();
    match hops.len() {
        0 => OneOrSome::One(ClientChainHop::Single(ConfigSelection::Config(
            ClientConfig::default(),
        ))),
        1 => OneOrSome::One(hops.remove(0)),
        _ => OneOrSome::Some(hops),
    }
}
impl<H: Serialize> Serialize for ShadowTlsRemoteHandshakeRecord<H> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;

        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("address", &self.address)?;
        map.serialize_entry("client_chain", &self.client_chain)?;
        map.end()
    }
}

#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)]
pub enum ShadowTlsServerHandshakeConfig {
    // Do the handshake locally with the provided TLS config.
    // This does not require a remote server, but for most clients,
    // the provided certificate must be signed by a trusted CA.
    Local(ShadowTlsLocalHandshake),
    Remote(ShadowTlsRemoteHandshake),
}

impl<'de> serde::de::Deserialize<'de> for ShadowTlsServerHandshakeConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        use serde::de::Error;
        let value = Value::deserialize(deserializer)?;

        // Check if it's a mapping (as it should be)
        let map = value.as_object().ok_or_else(|| {
            Error::custom("Expected a JSON object for ShadowTLS handshake config")
        })?;
        if map.contains_key("cert") || map.contains_key("key") {
            return Self::local(value);
        }
        if map.contains_key("address") {
            return Self::remote(value);
        }
        let found_fields: Vec<String> = map.keys().cloned().collect();

        Err(Error::custom(format!(
            "Unable to determine ShadowTLS handshake type. Found fields: {found_fields:?}. Expected one of:\n\
                - Local handshake: must have 'cert' and 'key' fields\n\
                - Remote handshake: must have 'address' field"
        )))
    }
}
impl ShadowTlsServerHandshakeConfig {
    fn local<E: serde::de::Error>(value: Value) -> Result<Self, E> {
        let handshake: ShadowTlsLocalHandshake = serde_json::from_value(value).map_err(|e| {
            E::custom(format!(
                "Failed to parse local ShadowTLS handshake config: {e}. \
                    Local handshake requires 'cert' and 'key' fields, with optional \
                    'alpn_protocols', 'client_ca_certs', and 'client_fingerprints'"
            ))
        })?;

        Ok(ShadowTlsServerHandshakeConfig::Local(handshake))
    }
    fn remote<E: serde::de::Error>(value: Value) -> Result<Self, E> {
        let handshake: ShadowTlsRemoteHandshake = serde_json::from_value(value).map_err(|e| {
            E::custom(format!(
                "Failed to parse remote ShadowTLS handshake config: {e}. \
                    Remote handshake requires 'address' field, with optional 'client_chain'"
            ))
        })?;

        Ok(ShadowTlsServerHandshakeConfig::Remote(handshake))
    }
}
impl serde::ser::Serialize for ShadowTlsServerHandshakeConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::ser::Serializer,
    {
        match self {
            ShadowTlsServerHandshakeConfig::Local(handshake) => handshake.serialize(serializer),
            ShadowTlsServerHandshakeConfig::Remote(handshake) => handshake.serialize(serializer),
        }
    }
}
