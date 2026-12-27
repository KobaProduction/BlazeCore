use super::*;
use serde::de::{DeserializeOwned, Error};
use serde_json::{Map, Value};

const VALID_FIELDS: &[&str] = &[
    "name",
    "address",
    "addresses",
    "path", // BindLocation (flattened)
    "protocol",
    "transport",
    "tcp_settings",
    "quic_settings",
    "rules",
    "rule",
    "dns",
    "sniff",
];

impl<'de> serde::de::Deserialize<'de> for ServerConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        let value = Value::deserialize(deserializer)?;
        let map = value
            .as_object()
            .ok_or_else(|| D::Error::custom("ServerConfig must be a JSON object"))?;
        validate_keys::<D::Error>(map)?;
        let protocol = map
            .get("protocol")
            .ok_or_else(|| D::Error::custom("missing 'protocol' field in server config"))?;
        let protocol = serde_json::from_value(protocol.clone())
            .map_err(|e| D::Error::custom(format!("invalid protocol: {e}")))?;
        let fields = ServerFields {
            map,
            wireguard: matches!(protocol, ServerProxyConfig::Wireguard(_)),
        };
        fields.decode(protocol)
    }
}

type Object = Map<String, Value>;

fn validate_keys<E: Error>(map: &Object) -> Result<(), E> {
    for key in map.keys() {
        if !VALID_FIELDS.contains(&key.as_str()) {
            return Err(E::custom(format!(
                "unknown field `{}` in server config. Expected one of: {}",
                key,
                VALID_FIELDS.join(", ")
            )));
        }
    }
    Ok(())
}

struct ServerFields<'a> {
    map: &'a Object,
    wireguard: bool,
}

fn parse<T: DeserializeOwned, E: Error>(
    field: &str,
    value: Option<&Value>,
) -> Result<Option<T>, E> {
    value
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|e| E::custom(format!("invalid {field}: {e}")))
}

impl ServerFields<'_> {
    fn decode<E: Error>(&self, protocol: ServerProxyConfig) -> Result<ServerConfig, E> {
        let bind_location = self.binding::<E>()?;
        let transport = parse::<_, E>("transport", self.map.get("transport"))?
            .unwrap_or_else(|| self.default_transport());
        let tcp_settings = self.optional::<_, E>("tcp_settings")?;
        let quic_settings = self.optional::<_, E>("quic_settings")?;
        let rules = self.rules::<E>()?;
        let dns = self.optional::<_, E>("dns")?;
        let sniff = parse::<_, E>("sniff", self.map.get("sniff"))?.unwrap_or(false);
        let name = self.name::<E>()?;
        Ok(ServerConfig {
            name,
            sniff,
            bind_location,
            protocol,
            transport,
            tcp_settings,
            quic_settings,
            rules,
            dns,
        })
    }

    fn name<E: Error>(&self) -> Result<Option<String>, E> {
        self.map
            .get("name")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(E::custom)
    }
    fn optional<T: DeserializeOwned, E: Error>(&self, key: &str) -> Result<Option<T>, E> {
        parse(key, self.map.get(key).filter(|v| !v.is_null()))
    }

    fn check_binding<E: Error>(&self) -> Result<(), E> {
        if self.wireguard
            && ["address", "addresses", "path"]
                .into_iter()
                .filter(|field| self.map.contains_key(*field))
                .count()
                > 1
        {
            return Err(E::custom(
                "WireGuard server must specify only one of address, addresses, or path",
            ));
        }
        Ok(())
    }

    fn binding<E: Error>(&self) -> Result<BindLocation, E> {
        self.check_binding::<E>()?;
        let map = self.map;
        if let Some(v) = map.get("address").or_else(|| map.get("addresses")) {
            return self.address(v);
        }
        if let Some(v) = map.get("path") {
            return serde_json::from_value(v.clone())
                .map(BindLocation::Path)
                .map_err(|e| E::custom(format!("invalid path: {e}")));
        }
        if self.wireguard {
            return Ok(BindLocation::Unspecified {});
        }
        Err(E::custom(
            "server config must have 'address', 'addresses', or 'path' field",
        ))
    }

    fn address<E: Error>(&self, v: &Value) -> Result<BindLocation, E> {
        if self.wireguard {
            // Checks literal syntax before range parsing can collapse duplicate ports.
            let _: OneOrSome<SocketAddr> = serde_json::from_value(v.clone()).map_err(|_| {
                E::custom("WireGuard server requires one literal UDP socket address")
            })?;
        }
        serde_json::from_value(v.clone())
            .map(BindLocation::Address)
            .map_err(|e| E::custom(format!("invalid address: {e}")))
    }
    fn default_transport(&self) -> Transport {
        if self.wireguard {
            Transport::Udp
        } else {
            Transport::default()
        }
    }
    fn rules<E: Error>(&self) -> Result<NoneOrSome<ConfigSelection<RuleConfig>>, E> {
        let value = self
            .map
            .get("rules")
            .or_else(|| self.map.get("rule"))
            .filter(|v| !v.is_null());
        Ok(parse::<_, E>("rules", value)?.unwrap_or_else(|| {
            if self.wireguard {
                NoneOrSome::None
            } else {
                direct_allow_rule()
            }
        }))
    }
}
