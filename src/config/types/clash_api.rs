use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use super::BindLocation;
use crate::address::NetLocationPortRange;
use crate::option_util::OneOrSome;

#[derive(Clone, PartialEq)]
pub struct ClashApiConfig {
    pub bind: BindLocation,
    pub secret: String,
    pub cors_origins: Vec<String>,
    pub allow_private_network: bool,
    pub connection_notes: bool,
    pub management_api: bool,
}

impl fmt::Debug for ClashApiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClashApiConfig")
            .field("bind", &self.bind)
            .field("secret", &"[redacted]")
            .field("cors_origins", &self.cors_origins)
            .field("allow_private_network", &self.allow_private_network)
            .field("connection_notes", &self.connection_notes)
            .field("management_api", &self.management_api)
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fields {
    clash_api_address: Option<OneOrSome<NetLocationPortRange>>,
    clash_api_path: Option<PathBuf>,
    secret: String,
    #[serde(default)]
    cors_origins: Vec<String>,
    #[serde(default)]
    allow_private_network: bool,
    #[serde(default)]
    connection_notes: bool,
    #[serde(default)]
    management_api: bool,
}

impl<'de> Deserialize<'de> for ClashApiConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let value = serde_json::Value::deserialize(deserializer)?;
        validate_mapping(&value).map_err(D::Error::custom)?;
        // Serde's value errors can contain the supplied secret.
        let fields: Fields =
            serde_json::from_value(value).map_err(|_| Error::custom("invalid Clash API fields"))?;
        Self::from_fields(fields).map_err(D::Error::custom)
    }
}
impl ClashApiConfig {
    fn from_fields(fields: Fields) -> Result<Self, &'static str> {
        fields.validate()?;
        let bind = fields_bind(
            fields.clash_api_address,
            fields.clash_api_path,
            fields.management_api,
            &fields.secret,
        )?;
        check_management(&bind, fields.management_api, &fields.cors_origins)?;
        Ok(Self {
            bind,
            secret: fields.secret,
            cors_origins: fields.cors_origins,
            allow_private_network: fields.allow_private_network,
            connection_notes: fields.connection_notes,
            management_api: fields.management_api,
        })
    }
}

fn check_management(
    bind: &BindLocation,
    management: bool,
    origins: &[String],
) -> Result<(), &'static str> {
    if management && (!matches!(bind, BindLocation::Path(_)) || !origins.is_empty()) {
        return Err("management_api requires a private local endpoint without CORS origins");
    }
    Ok(())
}
fn validate_mapping(value: &serde_json::Value) -> Result<(), &'static str> {
    let map = value
        .as_object()
        .ok_or("Clash API config must be a mapping")?;
    if map.contains_key("clash_api_address") == map.contains_key("clash_api_path") {
        return Err("specify exactly one of clash_api_address and clash_api_path");
    }
    Ok(())
}
impl Fields {
    fn validate(&self) -> Result<(), &'static str> {
        if self.secret.is_empty() {
            return Err("Clash API secret must be nonempty");
        }
        for origin in &self.cors_origins {
            validate_origin(origin)?;
        }
        Ok(())
    }
}

fn validate_origin(origin: &str) -> Result<(), &'static str> {
    if origin == "*" {
        return Ok(());
    }
    let parsed = url::Url::parse(origin).map_err(|_| "invalid Clash API CORS origin")?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.origin().ascii_serialization() != origin
    {
        return Err(
            "Clash API CORS origins must be '*' or exact HTTP(S) origins without paths or credentials",
        );
    }
    Ok(())
}

fn fields_bind(
    address: Option<OneOrSome<NetLocationPortRange>>,
    path: Option<PathBuf>,
    management: bool,
    secret: &str,
) -> Result<BindLocation, &'static str> {
    match (address, path) {
        (Some(addresses), None) if addresses.iter().next().is_some() => {
            Ok(BindLocation::Address(addresses))
        }
        (None, Some(path)) if path.is_absolute() && path.file_name().is_some() => {
            if !private_endpoint(&path, management, secret) {
                return Err("expected a private management endpoint");
            }
            Ok(BindLocation::Path(path))
        }
        _ => Err("Clash API requires nonempty addresses or an absolute local endpoint path"),
    }
}

fn private_endpoint(path: &std::path::Path, management: bool, secret: &str) -> bool {
    if cfg!(unix) {
        return true;
    }
    cfg!(windows)
        && management
        && secret.len() >= 32
        && path
            .to_str()
            .and_then(|name| name.strip_prefix(r"\\.\pipe\blazecore-"))
            .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}

impl Serialize for ClashApiConfig {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        self.write_bind(&mut map)?;
        map.serialize_entry("secret", &self.secret)?;
        if !self.cors_origins.is_empty() {
            map.serialize_entry("cors_origins", &self.cors_origins)?;
        }
        if self.allow_private_network {
            map.serialize_entry("allow_private_network", &true)?;
        }
        if self.connection_notes {
            map.serialize_entry("connection_notes", &true)?;
        }
        if self.management_api {
            map.serialize_entry("management_api", &true)?;
        }
        map.end()
    }
}
impl ClashApiConfig {
    fn write_bind<M: serde::ser::SerializeMap>(&self, map: &mut M) -> Result<(), M::Error> {
        match &self.bind {
            BindLocation::Address(addresses) => {
                map.serialize_entry("clash_api_address", addresses)?
            }
            BindLocation::Path(path) => map.serialize_entry("clash_api_path", path)?,
            BindLocation::Internal { .. } | BindLocation::Unspecified {} => {
                return Err(serde::ser::Error::custom("Clash API listener has no bind"));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CacheFileConfig {
    pub cache_file_path: PathBuf,
}

impl<'de> Deserialize<'de> for CacheFileConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Fields {
            cache_file_path: PathBuf,
        }
        let fields = Fields::deserialize(deserializer)?;
        let path = &fields.cache_file_path;
        if path.as_os_str().is_empty()
            || path.file_name().is_none()
            || path.as_os_str().to_string_lossy().ends_with(".lock")
        {
            return Err(serde::de::Error::custom(
                "cache_file_path must name a nonempty file; the .lock suffix is reserved",
            ));
        }
        Ok(Self {
            cache_file_path: fields.cache_file_path,
        })
    }
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct ControlConfig {
    pub listeners: Vec<ClashApiConfig>,
    pub cache_file_path: Option<PathBuf>,
}

impl ControlConfig {
    #[cfg(any(target_os = "android", target_os = "ios", feature = "ffi", test))]
    pub fn reject_ffi(&self) -> std::io::Result<()> {
        if !self.listeners.is_empty() || self.cache_file_path.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Clash controller and cache configuration are not supported by the FFI lifecycle",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, create_server_configs};

    #[test]
    fn connection_notes_opt_in_roundtrips_and_defaults_off() {
        let mut base = serde_json::json!({"clash_api_address":"127.0.0.1:9090","secret":"test"});
        let disabled: ClashApiConfig = serde_json::from_value(base.clone()).unwrap();
        assert!(!disabled.connection_notes);
        assert!(
            !serde_json::to_string(&disabled)
                .unwrap()
                .contains("connection_notes")
        );
        base["connection_notes"] = true.into();
        let enabled: ClashApiConfig = serde_json::from_value(base).unwrap();
        assert!(enabled.connection_notes);
        assert_eq!(
            serde_json::from_str::<ClashApiConfig>(&serde_json::to_string(&enabled).unwrap())
                .unwrap(),
            enabled
        );
        assert_ne!(disabled, enabled);
    }

    const LISTENERS: &str = r#"
[
  {
    "clash_api_address": "0.0.0.0:9090",
    "secret": "first"
  },
  {
    "clash_api_address": [
      "127.0.0.1:9091",
      "[::1]:9091"
    ],
    "secret": "second"
  },
  {
    "cache_file_path": "./cache.db"
  }
]
"#;
    #[test]
    fn flat_clash_api_entries_share_one_control_config() {
        let configs = serde_json::from_str(LISTENERS).unwrap();
        let validated = create_server_configs(configs).unwrap();
        assert!(validated.configs.is_empty());
        assert_eq!(validated.control.listeners.len(), 2);
        assert_eq!(validated.control.cache_file_path, Some("./cache.db".into()));
        assert!(validated.control.reject_ffi().is_err());
        assert!(ControlConfig::default().reject_ffi().is_ok());
        assert!(!format!("{:?}", validated.control).contains("first"));
        let yaml = serde_json::to_string(&validated.control.listeners[0]).unwrap();
        assert_eq!(
            serde_json::from_str::<ClashApiConfig>(&yaml).unwrap(),
            validated.control.listeners[0]
        );
    }

    #[test]
    fn clash_api_rejects_ambiguous_and_secret_leaking_shapes() {
        for input in [
            r#"{"clash_api_address":null,"secret":"hidden"}"#,
            r#"{"clash_api_address":[],"secret":"hidden"}"#,
            r#"{"clash_api_address":"127.0.0.1:9","clash_api_path":null,"secret":"hidden"}"#,
            r#"{"clash_api_address":"127.0.0.1:9","secret":""}"#,
            r#"{"clash_api_address":"127.0.0.1:9","secret":"hidden","pem":"x","data":"hidden"}"#,
            r#"{"clash_api_address":"127.0.0.1:9","secret":"hidden","cache_file_path":"cache.db"}"#,
            r#"{"clash_api_path":"relative.sock","secret":"hidden"}"#,
            r#"{"clash_api":{"address":"127.0.0.1:9","secret":"hidden"}}"#,
        ] {
            let error = serde_json::from_str::<Config>(input).unwrap_err();
            assert!(!error.to_string().contains("hidden"));
        }
    }

    #[test]
    fn clash_api_origins_are_exact_or_explicitly_unrestricted() {
        for origin in [
            "null",
            "https://example.com/",
            "https://user@example.com",
            "https://example.com/path",
        ] {
            let input = serde_json::json!({
                "clash_api_address":"127.0.0.1:9","secret":"hidden","cors_origins":[origin]
            });
            assert!(serde_json::from_value::<ClashApiConfig>(input).is_err());
        }
        let config: ClashApiConfig = serde_json::from_str(
            r#"{"clash_api_address":"127.0.0.1:9","secret":"hidden","cors_origins":["https://dashboard.example.com"]}"#,
        ).unwrap();
        assert_eq!(config.cors_origins, ["https://dashboard.example.com"]);
        assert_wildcard_origins();
    }
    fn assert_wildcard_origins() {
        for origins in [vec!["*"], vec!["https://dashboard.example.com", "*"]] {
            let input = serde_json::json!({
                "clash_api_address":"127.0.0.1:9","secret":"hidden","cors_origins":origins
            });
            let config: ClashApiConfig = serde_json::from_value(input).unwrap();
            assert!(config.cors_origins.iter().any(|origin| origin == "*"));
            let yaml = serde_json::to_string(&config).unwrap();
            assert_eq!(
                serde_json::from_str::<ClashApiConfig>(&yaml).unwrap(),
                config
            );
        }
    }

    #[test]
    fn clash_api_cache_is_explicit_and_unique() {
        for input in [
            r#"{"cache_file_path":""}"#,
            r#"{"cache_file_path":null}"#,
            r#"{"cache_file_path":"cache.db.lock"}"#,
            r#"{"cache_file_path":"cache.db","enabled":true}"#,
        ] {
            assert!(serde_json::from_str::<Config>(input).is_err());
        }
        let configs = serde_json::from_str(
            r#"[{"cache_file_path":"first.db"},{"cache_file_path":"second.db"}]"#,
        )
        .unwrap();
        assert!(create_server_configs(configs).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn management_pipe_requires_restricted_name_and_private_access() {
        let config = serde_json::json!({
            "clash_api_path": r"\\.\pipe\blazecore-0123456789abcdef0123456789abcdef",
            "management_api":true,
            "secret":"x".repeat(32)
        });
        assert!(serde_json::from_value::<ClashApiConfig>(config.clone()).is_ok());
        for (key, value) in invalid_pipe_settings() {
            let mut invalid = config.clone();
            invalid[key] = value;
            assert!(
                serde_json::from_value::<ClashApiConfig>(invalid).is_err(),
                "{key}"
            );
        }
    }
    #[cfg(windows)]
    fn invalid_pipe_settings() -> [(&'static str, serde_json::Value); 5] {
        [
            ("management_api", serde_json::json!(false)),
            ("secret", serde_json::json!("x".repeat(31))),
            ("cors_origins", serde_json::json!(["*"])),
            (
                "clash_api_path",
                serde_json::json!(r"\\.\pipe\blazecore-short"),
            ),
            (
                "clash_api_path",
                serde_json::json!(r"\\.\pipe\blazecore-0123456789abcdef0123456789abcdeg"),
            ),
        ]
    }
    #[cfg(unix)]
    #[test]
    fn clash_api_unix_socket_roundtrips() {
        let config: ClashApiConfig = serde_json::from_str(
            r#"{"clash_api_path":"/run/blazecore/clash.sock","secret":"hidden"}"#,
        )
        .unwrap();
        let yaml = serde_json::to_string(&config).unwrap();
        assert_eq!(
            serde_json::from_str::<ClashApiConfig>(&yaml).unwrap(),
            config
        );
    }
}
