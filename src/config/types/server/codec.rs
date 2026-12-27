use super::*;
/// Custom deserializer for ServerProxyConfig::Shadowsocks
pub(super) fn deserialize_shadowsocks_server<'de, D>(
    deserializer: D,
) -> Result<(ShadowsocksConfig, bool), D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ShadowsocksServerTemp {
        cipher: String,
        #[serde(deserialize_with = "deserialize_required_proxy_password")]
        password: String,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    }

    let temp = ShadowsocksServerTemp::deserialize(deserializer)?;
    let config =
        ShadowsocksConfig::from_fields(&temp.cipher, &temp.password).map_err(Error::custom)?;

    Ok((config, temp.udp_enabled))
}

/// Custom serializer for ServerProxyConfig::Shadowsocks - flattens config fields
pub(super) fn serialize_shadowsocks_server<S>(
    config: &ShadowsocksConfig,
    udp_enabled: &bool,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    use serde::ser::SerializeStruct;

    let mut state = serializer.serialize_struct("Shadowsocks", 3)?;
    config.serialize_fields(&mut state)?;
    state.serialize_field("udp_enabled", udp_enabled)?;
    state.end()
}

type TrojanFields = (Option<String>, bool, Option<ShadowsocksConfig>);

type Hysteria2Fields = (Option<String>, bool, bool);

pub(super) fn deserialize_hysteria2_server<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Hysteria2Fields, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fields {
        #[serde(default, deserialize_with = "deserialize_proxy_password")]
        password: Option<String>,
        #[serde(default)]
        managed_users: bool,
        #[serde(default = "default_true")]
        udp_enabled: bool,
    }

    let fields = Fields::deserialize(deserializer)?;
    Ok((fields.password, fields.managed_users, fields.udp_enabled))
}

type TuicFields = (Option<String>, Option<String>, bool, bool);

pub(super) fn deserialize_tuic_server<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<TuicFields, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fields {
        uuid: Option<String>,
        password: Option<String>,
        #[serde(default)]
        managed_users: bool,
        #[serde(default)]
        zero_rtt_handshake: bool,
    }

    let fields = Fields::deserialize(deserializer)?;
    Ok((
        fields.uuid,
        fields.password,
        fields.managed_users,
        fields.zero_rtt_handshake,
    ))
}

type AnyTlsFields = (
    Option<OneOrSome<AnyTlsUserConfig>>,
    bool,
    Option<Vec<String>>,
    bool,
    Option<NetLocation>,
);

type NaiveFields = (
    Option<OneOrSome<NaiveUserConfig>>,
    bool,
    bool,
    Option<NaiveFallbackConfig>,
    bool,
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NaiveSettings {
    #[serde(alias = "user")]
    users: Option<OneOrSome<NaiveUserConfig>>,
    #[serde(default)]
    managed_users: bool,
    #[serde(default = "default_true")]
    padding: bool,
    fallback: Option<NaiveFallbackConfig>,
    #[serde(default = "default_true")]
    udp_enabled: bool,
}
pub(super) fn deserialize_naive_server<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<NaiveFields, D::Error> {
    let fields = NaiveSettings::deserialize(deserializer)?;
    Ok((
        fields.users,
        fields.managed_users,
        fields.padding,
        fields.fallback,
        fields.udp_enabled,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnyTlsSettings {
    #[serde(alias = "user")]
    users: Option<OneOrSome<AnyTlsUserConfig>>,
    #[serde(default)]
    managed_users: bool,
    #[serde(alias = "padding")]
    padding_scheme: Option<Vec<String>>,
    #[serde(default = "default_true")]
    udp_enabled: bool,
    fallback: Option<NetLocation>,
}
pub(super) fn deserialize_anytls_server<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<AnyTlsFields, D::Error> {
    let fields = AnyTlsSettings::deserialize(deserializer)?;
    Ok((
        fields.users,
        fields.managed_users,
        fields.padding_scheme,
        fields.udp_enabled,
        fields.fallback,
    ))
}

pub(super) fn deserialize_trojan_server<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<TrojanFields, D::Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Fields {
        password: Option<String>,
        #[serde(default)]
        managed_users: bool,
        shadowsocks: Option<ShadowsocksConfig>,
    }

    let fields = Fields::deserialize(deserializer)?;
    Ok((fields.password, fields.managed_users, fields.shadowsocks))
}

type VmessFields = (String, Option<String>, bool, bool);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VmessServerTemp {
    cipher: String,
    user_id: Option<String>,
    #[serde(default)]
    managed_users: bool,
    #[serde(default = "default_true")]
    udp_enabled: bool,
    #[serde(default)]
    force_aead: Option<bool>,
}
/// Custom deserializer for ServerProxyConfig::Vmess that validates legacy force_aead field
pub(super) fn deserialize_vmess_server<'de, D>(deserializer: D) -> Result<VmessFields, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let temp = VmessServerTemp::deserialize(deserializer)?;
    validate_aead::<D::Error>(temp.force_aead)?;
    Ok((
        temp.cipher,
        temp.user_id,
        temp.managed_users,
        temp.udp_enabled,
    ))
}
fn validate_aead<E: serde::de::Error>(setting: Option<bool>) -> Result<(), E> {
    if let Some(force_aead_value) = setting {
        if !force_aead_value {
            return Err(E::custom(
                "Non-AEAD VMess mode (force_aead=false) is no longer supported. \
                 Please remove the force_aead field from your configuration, or set it to true.",
            ));
        }
        // Warn about deprecated field
        log::warn!(
            "The 'force_aead' field in VMess server configuration is deprecated and will be removed in a future version. \
             AEAD mode is now always enabled. Please remove this field from your configuration."
        );
    }
    Ok(())
}
