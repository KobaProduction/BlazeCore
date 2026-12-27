use super::*;

/// Custom deserializer for ClientProxyConfig::Shadowsocks
pub(super) fn deserialize_shadowsocks_client<'de, D>(
    deserializer: D,
) -> Result<(ShadowsocksConfig, bool), D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ShadowsocksClientTemp {
        cipher: String,
        #[serde(deserialize_with = "deserialize_required_proxy_password")]
        password: String,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    }

    let temp = ShadowsocksClientTemp::deserialize(deserializer)?;
    let config = ShadowsocksConfig::from_client_fields(&temp.cipher, &temp.password)
        .map_err(Error::custom)?;

    Ok((config, temp.udp_enabled))
}

/// Custom serializer for ClientProxyConfig::Shadowsocks - flattens config fields
pub(super) fn serialize_shadowsocks_client<S>(
    config: &ShadowsocksConfig,
    udp_enabled: &bool,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeStruct;

    // Only serialize udp_enabled if it's not the default (true)
    let field_count = if *udp_enabled { 2 } else { 3 };
    let mut state = serializer.serialize_struct("Shadowsocks", field_count)?;
    config.serialize_fields(&mut state)?;
    if !*udp_enabled {
        state.serialize_field("udp_enabled", udp_enabled)?;
    }
    state.end()
}

/// Custom deserializer for ClientProxyConfig::Snell - flattens config fields
pub(super) fn deserialize_snell_client<'de, D>(
    deserializer: D,
) -> Result<(ShadowsocksConfig, bool), D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SnellClientTemp {
        cipher: String,
        password: String,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    }

    let temp = SnellClientTemp::deserialize(deserializer)?;
    let config =
        ShadowsocksConfig::from_fields(&temp.cipher, &temp.password).map_err(Error::custom)?;

    Ok((config, temp.udp_enabled))
}

/// Custom serializer for ClientProxyConfig::Snell - flattens config fields
pub(super) fn serialize_snell_client<S>(
    config: &ShadowsocksConfig,
    udp_enabled: &bool,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeStruct;

    // Only serialize udp_enabled if it's not the default (true)
    let field_count = if *udp_enabled { 2 } else { 3 };
    let mut state = serializer.serialize_struct("Snell", field_count)?;
    config.serialize_fields(&mut state)?;
    if !*udp_enabled {
        state.serialize_field("udp_enabled", udp_enabled)?;
    }
    state.end()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VmessClientTemp {
    cipher: String,
    user_id: String,
    #[serde(default, alias = "force_aead")]
    aead: Option<bool>,
    #[serde(default = "default_true")]
    udp_enabled: bool,
    #[serde(default)]
    h2mux: Option<H2MuxConfig>,
}

type VmessClientFields = (String, String, bool, Option<H2MuxConfig>);

/// Custom deserializer for ClientProxyConfig::Vmess that validates legacy aead field
pub(super) fn deserialize_vmess_client<'de, D>(
    deserializer: D,
) -> Result<VmessClientFields, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;

    let temp = VmessClientTemp::deserialize(deserializer)?;

    // Check if aead/force_aead was explicitly set
    if let Some(aead_value) = temp.aead {
        if !aead_value {
            return Err(Error::custom(
                "Non-AEAD VMess mode (aead=false or force_aead=false) is no longer supported. \
                 Please remove the aead/force_aead field from your configuration, or set it to true.",
            ));
        }
        // Warn about deprecated field
        log::warn!(
            "The 'aead'/'force_aead' field in VMess client configuration is deprecated and will be removed in a future version. \
             AEAD mode is now always enabled. Please remove this field from your configuration."
        );
    }

    Ok((temp.cipher, temp.user_id, temp.udp_enabled, temp.h2mux))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsClientConfigTemp {
    #[serde(default)]
    fingerprint: Option<super::super::TlsFingerprint>,
    #[serde(default)]
    key_exchange_groups: super::super::tls::TlsKeyExchangeGroups,
    #[serde(default = "default_true")]
    verify: bool,
    #[serde(alias = "server_fingerprint", default)]
    server_fingerprints: NoneOrSome<String>,
    #[serde(default)]
    sni_hostname: NoneOrOne<String>,
    #[serde(alias = "alpn_protocol", default)]
    alpn_protocols: NoneOrSome<String>,
    #[serde(default)]
    tls_buffer_size: Option<usize>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    cert: Option<String>,
    #[serde(default)]
    shadowtls_password: Option<String>,
    #[serde(default)]
    vision: bool,
    protocol: Box<ClientProxyConfig>,
}

/// Custom deserializer for TlsClientConfig that handles deprecated shadowtls_password field
pub(super) fn deserialize_tls_variant<'de, D>(deserializer: D) -> Result<TlsClientConfig, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mut fields = TlsClientConfigTemp::deserialize(deserializer)?;
    fields.validate::<D::Error>()?;
    if let Some(password) = fields.shadowtls_password.take() {
        fields.validate_shadowtls::<D::Error>()?;
        fields.protocol = Box::new(ClientProxyConfig::ShadowTls {
            password,
            sni_hostname: fields.sni_hostname.clone().into_option(),
            protocol: fields.protocol,
        });
    }
    Ok(fields.into_config())
}

impl TlsClientConfigTemp {
    fn validate<E: serde::de::Error>(&self) -> Result<(), E> {
        if self.fingerprint.is_some() && !self.key_exchange_groups.is_default() {
            return Err(E::custom(
                "fingerprint and key_exchange_groups cannot be combined",
            ));
        }

        // Check for mutually exclusive fields
        if self.vision && self.shadowtls_password.is_some() {
            return Err(E::custom(
                "TLS client config cannot have both vision=true and shadowtls_password set. \
             Vision and ShadowTLS are incompatible. \
             Use either 'vision: true' with regular TLS, or 'type: shadowtls' for ShadowTLS.",
            ));
        }
        Ok(())
    }
    fn validate_shadowtls<E: serde::de::Error>(&self) -> Result<(), E> {
        if self.fingerprint.is_some() {
            return Err(E::custom(
                "fingerprint requires ordinary TLS, not deprecated shadowtls_password",
            ));
        }
        if !self.key_exchange_groups.is_default() {
            return Err(E::custom(
                "key_exchange_groups requires ordinary TLS, not deprecated shadowtls_password",
            ));
        }
        log::warn!(
            "The 'shadowtls_password' field in TLS client configuration is deprecated. \
             Please use 'type: shadowtls' with 'password' field instead. \
             This field will be removed in a future version."
        );
        Ok(())
    }
    fn into_config(self) -> TlsClientConfig {
        TlsClientConfig {
            fingerprint: self.fingerprint,
            key_exchange_groups: self.key_exchange_groups,
            verify: self.verify,
            server_fingerprints: self.server_fingerprints,
            sni_hostname: self.sni_hostname,
            alpn_protocols: self.alpn_protocols,
            tls_buffer_size: self.tls_buffer_size,
            key: self.key,
            cert: self.cert,
            vision: self.vision,
            protocol: self.protocol,
        }
    }
}

type ShadowTlsVariant = (String, Option<String>, Box<ClientProxyConfig>);

pub(super) fn deserialize_shadowtls_variant<'de, D>(
    deserializer: D,
) -> Result<ShadowTlsVariant, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ShadowTlsFields {
        password: String,
        #[serde(default)]
        sni_hostname: Option<String>,
        protocol: Box<ClientProxyConfig>,
    }
    let fields = ShadowTlsFields::deserialize(deserializer)?;
    Ok((fields.password, fields.sni_hostname, fields.protocol))
}

fn explicit_transport<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Transport>, D::Error> {
    Transport::deserialize(deserializer).map(Some)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    bind_interface: NoneOrOne<String>,
    #[serde(default = "unspecified_address")]
    address: NetLocation,
    protocol: ClientProxyConfig,
    #[serde(default)]
    target_strategy: TargetStrategy,
    #[serde(default, deserialize_with = "explicit_transport")]
    transport: Option<Transport>,
    tcp_settings: Option<TcpConfig>,
    quic_settings: Option<ClientQuicConfig>,
}
impl<'de> Deserialize<'de> for ClientConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let fields = Fields::deserialize(deserializer)?;
        let transport = fields
            .transport
            .unwrap_or_else(|| default_transport(&fields.protocol));
        Ok(Self {
            name: fields.name,
            control: None,
            target_strategy: fields.target_strategy,
            bind_interface: fields.bind_interface,
            address: fields.address,
            protocol: fields.protocol,
            transport,
            tcp_settings: fields.tcp_settings,
            quic_settings: fields.quic_settings,
        })
    }
}
fn default_transport(protocol: &ClientProxyConfig) -> Transport {
    if protocol.is_wireguard() {
        Transport::Udp
    } else if protocol.is_native_quic() {
        Transport::Quic
    } else {
        Transport::Tcp
    }
}
