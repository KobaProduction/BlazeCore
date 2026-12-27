use super::*;
use serde::de::{DeserializeOwned, Error};
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GlobalSettingsEntry {
    #[serde(alias = "global_limits")]
    global_settings: Option<GlobalSettings>,
}

const DIRECT_OPTIONS: &[&str] = &[
    "anti_dpi",
    "max_segment_size",
    "receive_window_clamp",
    "udp_dont_fragment",
    "udp_allow_ipv4_fragmentation",
    "udp_ipv4_option_padding_bytes",
    "udp_hop_limit",
    "udp_hop_limit_datagrams",
    "tcp_hop_limit",
    "tcp_user_timeout_ms",
    "tcp_notsent_lowat_bytes",
    "ip_family",
    "tcp_inspection_timeout_ms",
    "tcp_inspection_max_bytes",
    "tcp_reject_before_dial",
];

impl<'de> serde::de::Deserialize<'de> for Config {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;

        // Check if it's a mapping (as all our configs should be)
        let map = value.as_object().ok_or_else(|| {
            D::Error::custom("Expected a JSON object for Config, but found a different type")
        })?;
        if map.contains_key("rule_cache_dir") {
            return Err(Error::custom(
                "rule_cache_dir must be inside global_settings",
            ));
        }
        if map.contains_key("global_settings") || map.contains_key("global_limits") {
            return settings(value);
        }
        decode_control(value)
    }
}
fn decode_control<E: Error>(value: Value) -> Result<Config, E> {
    if has_any(&value, &["clash_api_address", "clash_api_path"]) {
        return serde_json::from_value(value)
            .map(Config::ClashApi)
            .map_err(Error::custom);
    }
    if value.get("cache_file_path").is_some() {
        return serde_json::from_value(value)
            .map(Config::CacheFile)
            .map_err(Error::custom);
    }
    decode_group(value)
}

fn settings<E: Error>(value: Value) -> Result<Config, E> {
    let legacy = value.get("global_limits").is_some();
    let entry: GlobalSettingsEntry = decode::<_, E>(value, "global settings")?;
    if legacy {
        log::warn!(
            "global_limits will be deprecated in the next version; rename it to global_settings"
        );
    }
    Ok(Config::GlobalSettings(
        entry.global_settings.unwrap_or_default(),
    ))
}

fn decode_group<E: Error>(value: Value) -> Result<Config, E> {
    if value.get("rule_set").is_some() {
        return Err(Error::custom(
            "rule_set was replaced by rule_source_group with file paths in rules",
        ));
    }
    if value.get("certificate_source").is_some() {
        return decode(value, "certificate source configuration").map(Config::CertificateSource);
    }
    if value.get("pem").is_some() {
        return decode(value, "named PEM config").map(Config::NamedPem);
    }
    if value.get("client_group").is_some() {
        return decode_client(value);
    }
    decode_routes(value)
}

fn decode_client<E: Error>(value: Value) -> Result<Config, E> {
    if has_any(&value, DIRECT_OPTIONS) {
        decode(value, "profiled Direct outbound").map(Config::DirectOutbound)
    } else {
        decode(value, "client config group").map(Config::ClientConfigGroup)
    }
}

fn decode_routes<E: Error>(value: Value) -> Result<Config, E> {
    if value.get("rule_source_group").is_some() {
        return decode(value, "rule source group").map(Config::RuleSourceGroup);
    }
    if value.get("rule_group").is_some() {
        return decode(value, "rule config group").map(Config::RuleConfigGroup);
    }
    if value.get("dns_group").is_some() {
        return decode(value, "DNS config group").map(Config::DnsConfigGroup);
    }
    if has_any(&value, &["device_name", "device_fd", "auto_route"]) {
        return decode(value, "TUN config").map(Config::TunServer);
    }
    if has_any(&value, &["address", "addresses", "path", "protocol"]) {
        return decode(value, "server config").map(Config::Server);
    }
    unknown(&value)
}

fn has_any(value: &Value, keys: &[&str]) -> bool {
    keys.iter().any(|key| value.get(*key).is_some())
}

fn decode<T: DeserializeOwned, E: Error>(value: Value, kind: &str) -> Result<T, E> {
    serde_json::from_value(value).map_err(|e| E::custom(format!("invalid {kind}: {e}")))
}

fn unknown<E: Error>(value: &Value) -> Result<Config, E> {
    let map = value
        .as_object()
        .expect("expected previously validated config object");
    let found_fields: Vec<String> = map.keys().cloned().collect();

    Err(Error::custom(format!(
        "Unable to determine config type. Found fields: {found_fields:?}. Expected one of:\n\
                - Server config: must have 'address', 'addresses', or 'path' field\n\
                - Client config group: must have 'client_group' field\n\
                - Rule config group: must have 'rule_group' field\n\
                - DNS config group: must have 'dns_group' field\n\
                - Global settings: must have 'global_settings' field"
    )))
}
