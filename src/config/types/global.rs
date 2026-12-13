use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::AntiDpiProfileConfig;

#[derive(Debug, Clone, Default, Serialize)]
pub struct GlobalSettings {
    #[serde(flatten)]
    pub limits: GlobalLimits,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_cache_dir: Option<std::path::PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_dns: Option<super::dns::DnsConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wireguard_bootstrap_dns: Option<std::net::SocketAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ntp: Option<super::ntp::NtpConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linux_wireguard: Option<crate::config::LinuxWireguardConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_wireguard: Option<crate::config::WindowsWireguardConfig>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub anti_dpi_profiles: BTreeMap<String, AntiDpiProfileConfig>,
}

impl<'de> Deserialize<'de> for GlobalSettings {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        use serde_json::{Map, Value};

        // Splitting the map preserves strict limit validation without flatten + deny_unknown_fields.
        let mut fields = Map::<String, Value>::deserialize(deserializer)?;
        let rule_cache_dir = match fields.remove("rule_cache_dir") {
            Some(value) => serde_json::from_value(value).map_err(Error::custom)?,
            None => None,
        };
        let default_dns = match fields.remove("default_dns") {
            Some(value) => serde_json::from_value(value).map_err(Error::custom)?,
            None => None,
        };
        let wireguard_bootstrap_dns = match fields.remove("wireguard_bootstrap_dns") {
            Some(value) => serde_json::from_value(value).map_err(Error::custom)?,
            None => None,
        };
        let ntp = match fields.remove("ntp") {
            Some(value) => serde_json::from_value(value).map_err(Error::custom)?,
            None => None,
        };
        let linux_wireguard = match fields.remove("linux_wireguard") {
            Some(value) => serde_json::from_value(value).map_err(Error::custom)?,
            None => None,
        };
        let windows_wireguard = match fields.remove("windows_wireguard") {
            Some(value) => serde_json::from_value(value).map_err(Error::custom)?,
            None => None,
        };
        let anti_dpi_profiles: BTreeMap<String, AntiDpiProfileConfig> =
            match fields.remove("anti_dpi_profiles") {
                Some(value) => serde_json::from_value(value).map_err(Error::custom)?,
                None => BTreeMap::new(),
            };
        for (name, profile) in &anti_dpi_profiles {
            profile
                .to_strategy()
                .map_err(|error| Error::custom(format!("anti_dpi profile {name:?}: {error}")))?;
        }
        let limits = serde_json::from_value(Value::Object(fields)).map_err(Error::custom)?;
        Ok(Self {
            limits,
            rule_cache_dir,
            default_dns,
            wireguard_bootstrap_dns,
            ntp,
            linux_wireguard,
            windows_wireguard,
            anti_dpi_profiles,
        })
    }
}

/// Omitted admission caps are unlimited; transport buffer sizes remain finite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct GlobalLimits {
    pub max_connections: Option<usize>,
    pub max_connections_per_ip: Option<usize>,
    pub max_streams: Option<usize>,
    pub max_streams_per_connection: Option<usize>,
    pub max_udp_destinations: Option<usize>,
    pub quic_memory_bytes: Option<usize>,
    pub quic_receive_window: usize,
    pub quic_send_window: usize,
    pub quic_stream_window: usize,
    /// Admission estimate for Hickory's private H3 transport, not a hard buffer limit.
    pub quic_dns_memory_bytes: usize,
    pub quic_socket_buffer: usize,
    pub reload_grace_secs: u64,
}

impl Default for GlobalLimits {
    fn default() -> Self {
        Self {
            max_connections: None,
            max_connections_per_ip: None,
            max_streams: None,
            max_streams_per_connection: None,
            max_udp_destinations: None,
            quic_memory_bytes: None,
            quic_receive_window: 2 << 20,
            quic_send_window: 2 << 20,
            quic_stream_window: 256 << 10,
            quic_dns_memory_bytes: 16 << 20,
            quic_socket_buffer: 8 << 20,
            reload_grace_secs: 300,
        }
    }
}

impl GlobalLimits {
    pub fn validate(&self) -> std::io::Result<()> {
        for (name, value, max) in [
            ("max_connections", self.max_connections, usize::MAX),
            (
                "max_connections_per_ip",
                self.max_connections_per_ip,
                usize::MAX,
            ),
            ("max_streams", self.max_streams, usize::MAX),
            (
                "max_streams_per_connection",
                self.max_streams_per_connection,
                65535,
            ),
            (
                "max_udp_destinations",
                self.max_udp_destinations,
                usize::MAX,
            ),
            ("quic_memory_bytes", self.quic_memory_bytes, usize::MAX),
        ] {
            if value.is_some_and(|value| value == 0 || value > max) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("global_settings.{name} must be in 1..={max}; omit it for unlimited"),
                ));
            }
        }
        for (name, value, min, max) in [
            (
                "quic_receive_window",
                self.quic_receive_window,
                65536,
                64 << 20,
            ),
            ("quic_send_window", self.quic_send_window, 65536, 64 << 20),
            (
                "quic_stream_window",
                self.quic_stream_window,
                16384,
                64 << 20,
            ),
            (
                "quic_dns_memory_bytes",
                self.quic_dns_memory_bytes,
                1 << 20,
                1 << 30,
            ),
            (
                "quic_socket_buffer",
                self.quic_socket_buffer,
                65536,
                16 << 20,
            ),
        ] {
            if !(min..=max).contains(&value) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("global_settings.{name} must be in {min}..={max}"),
                ));
            }
        }
        if self.reload_grace_secs > 86400 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "global_settings.reload_grace_secs must be at most 86400",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{create_server_configs, load_config_str};
    use serde_json::json;

    #[test]
    fn omitted_and_empty_limits_are_unlimited() {
        for document in [json!({"version": 1}), json!({"version": 1, "settings": {}})] {
            let result =
                create_server_configs(load_config_str(&document.to_string()).unwrap()).unwrap();
            assert!(result.configs.is_empty());
            assert_eq!(result.global_limits, GlobalLimits::default());
            assert!(result.global_limits.max_connections.is_none());
            assert!(result.global_limits.max_connections_per_ip.is_none());
            assert!(result.global_limits.max_streams.is_none());
            assert!(result.global_limits.max_streams_per_connection.is_none());
            assert!(result.global_limits.max_udp_destinations.is_none());
            assert!(result.global_limits.quic_memory_bytes.is_none());
            assert_eq!(result.global_limits.quic_socket_buffer, 8 << 20);
        }
    }

    #[test]
    fn settings_do_not_become_listeners() {
        let document = json!({
            "version": 1,
            "settings": {"max_connections":1024,"reload_grace_secs":0},
            "inbounds": {
                "local": {"listen": "0.0.0.0:1080", "protocol": {"type":"socks"}, "routing": "main"}
            },
            "routing": {"main":{"default":{"type":"route","target":"direct"}}}
        });
        let result =
            create_server_configs(load_config_str(&document.to_string()).unwrap()).unwrap();
        assert_eq!(result.global_limits.max_connections, Some(1024));
        assert_eq!(result.global_limits.reload_grace_secs, 0);
        assert_eq!(result.configs.len(), 1);
    }

    #[test]
    fn quic_socket_buffer_override_is_preserved() {
        let document = r#"{"version":1,"settings":{"quic_socket_buffer":65536}}"#;
        let result = create_server_configs(load_config_str(document).unwrap()).unwrap();
        assert_eq!(result.global_limits.quic_socket_buffer, 65536);
    }

    #[test]
    fn duplicate_entries_are_rejected_even_when_empty() {
        let document = r#"{"version":1,"settings":{},"settings":{}}"#;
        let error = load_config_str(document).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("duplicate_json_key at /settings")
        );
    }

    #[test]
    fn invalid_limits_and_unknown_fields_are_rejected() {
        for (field, value) in [
            ("max_connections", 0),
            ("max_streams", 0),
            ("quic_memory_bytes", 0),
            ("quic_receive_window", 1),
            ("quic_send_window", 67108865),
            ("quic_dns_memory_bytes", 0),
            ("quic_socket_buffer", 0),
            ("quic_socket_buffer", 16777217),
            ("reload_grace_secs", 86401),
        ] {
            let document = json!({"version": 1,"settings":{ (field): value }});
            assert!(
                create_server_configs(load_config_str(&document.to_string()).unwrap()).is_err(),
                "accepted {field}={value}"
            );
        }
        for settings in [
            json!({"unknown":2}),
            json!({"rule_cache_dir":"./cache","unknown":2}),
            json!({"limits":{"max_connections":2}}),
            json!({"rule_cache_dir":[]}),
            json!(false),
            json!([]),
        ] {
            let document = json!({"version":1,"settings":settings});
            assert!(
                load_config_str(&document.to_string()).is_err(),
                "{document}"
            );
        }
    }

    #[test]
    fn global_dns_and_settings_lower_to_one_settings_record() {
        for cache in [None, Some("./cache")] {
            let document = json!({
                "version": 1,
                "settings": {"max_connections":42,"reload_grace_secs":7,"rule_cache_dir":cache},
                "dns": {"default":{"servers":"system","fake_ip":false}},
            });
            let configs = load_config_str(&document.to_string()).unwrap();
            let [crate::config::Config::GlobalSettings(settings)] = configs.as_slice() else {
                panic!("expected global settings");
            };
            assert_eq!(settings.limits.max_connections, Some(42));
            assert_eq!(settings.limits.reload_grace_secs, 7);
            assert_eq!(settings.limits.quic_socket_buffer, 8 << 20);
            assert_eq!(settings.rule_cache_dir, cache.map(std::path::PathBuf::from));
            let settings = serde_json::to_value(settings).unwrap();
            assert_eq!(settings["default_dns"]["servers"], "system");
            assert_eq!(settings["default_dns"]["fake_ip"], false);
        }
    }

    #[test]
    fn standalone_cache_directory_is_rejected() {
        assert!(load_config_str(r#"{"version":1,"rule_cache_dir":"./cache"}"#).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn settings_cache_directory_is_anchored_to_declaring_file_without_creating_it() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("config.json");
        let cache = dir.path().join("cache");
        std::fs::write(
            &file,
            r#"{"version":1,"settings":{"max_connections":42,"rule_cache_dir":"./cache"}}"#,
        )
        .unwrap();
        let configs = crate::config::load_configs(&[file.to_str().unwrap().into()])
            .await
            .unwrap();
        let validated = create_server_configs(configs).unwrap();
        assert_eq!(validated.rule_cache_dir.as_ref(), Some(&cache));
        assert_eq!(validated.global_limits.max_connections, Some(42));
        assert!(!cache.exists());

        let other = dir.path().join("other.json");
        std::fs::write(&other, r#"{"version":1,"settings":{}}"#).unwrap();
        let error = crate::config::load_configs(&[
            file.to_str().unwrap().into(),
            other.to_str().unwrap().into(),
        ])
        .await
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("duplicate_config_definition at /settings")
        );
        assert!(!cache.exists());
    }
}
