use super::*;
use serde::de::{Error, SeqAccess, Visitor};
use serde_json::Value;
use std::fmt;

impl<'de> Deserialize<'de> for ClientChain {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(ClientChainVisitor)
    }
}

struct ClientChainVisitor;

impl<'de> Visitor<'de> for ClientChainVisitor {
    type Value = ClientChain;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(
            "a chain: either an array of hops, an object with 'chain' key, \
                     or a single hop (string/object)",
        )
    }

    // String → single hop chain (group reference)
    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: Error,
    {
        Ok(ClientChain {
            hops: OneOrSome::One(ClientChainHop::Single(ConfigSelection::GroupName(
                value.to_string(),
            ))),
        })
    }

    // Array → sequence of hops
    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut hops = Vec::new();
        while let Some(hop) = seq.next_element::<ClientChainHop>()? {
            hops.push(hop);
        }
        if hops.is_empty() {
            return Err(Error::custom("chain cannot be empty"));
        }
        Ok(ClientChain {
            hops: if hops.len() == 1 {
                OneOrSome::One(hops.into_iter().next().unwrap())
            } else {
                OneOrSome::Some(hops)
            },
        })
    }

    // Object → check for 'chain' key or treat as inline config
    fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let value = Value::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
        if let Some(chain_value) = value.get("chain") {
            let hops = serde_json::from_value(chain_value.clone()).map_err(|e| {
                A::Error::custom(format!(
                    "Invalid 'chain' value: {e}. Expected an array of hops."
                ))
            })?;
            return Ok(ClientChain { hops });
        }
        inline_chain(value)
    }
}
fn inline_chain<E: Error>(value: Value) -> Result<ClientChain, E> {
    let proxy: ClientConfig = serde_json::from_value(value).map_err(|e| {
        E::custom(format!(
            "Invalid chain. Expected one of:\n\
                         - An array of hops: [hop1, hop2, ...]\n\
                         - An object with 'chain' key: {{ chain: [...] }}\n\
                         - A single hop (group reference string or inline proxy config)\n\
                         \nParse error: {}",
            e
        ))
    })?;

    Ok(ClientChain {
        hops: OneOrSome::One(ClientChainHop::Single(ConfigSelection::Config(proxy))),
    })
}
impl Serialize for ClientChain {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;

        // Always serialize as { chain: [...] } for clarity
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("chain", &self.hops)?;
        map.end()
    }
}

impl<'de> serde::de::Deserialize<'de> for ClientChainHop {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(ClientChainHopVisitor)
    }
}

struct ClientChainHopVisitor;

impl<'de> Visitor<'de> for ClientChainHopVisitor {
    type Value = ClientChainHop;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str(
            "a string (group reference), an object with 'address'/'protocol' \
                     (single proxy), or an object with 'pool' key (pool of proxies)",
        )
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: Error,
    {
        // String -> Single group reference
        Ok(ClientChainHop::Single(ConfigSelection::GroupName(
            value.to_string(),
        )))
    }

    fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let value = Value::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
        if let Some(pool) = value.get("pool") {
            return serde_json::from_value(pool.clone()).map(ClientChainHop::Pool).map_err(|e|A::Error::custom(format!("Invalid pool in chain hop: {e}. Expected a list of proxy configurations and/or group references.")));
        }
        inline_hop(value)
    }
}
fn inline_hop<E: Error>(value: Value) -> Result<ClientChainHop, E> {
    let proxy: ClientConfig = serde_json::from_value(value).map_err(|e| {
        E::custom(format!(
            "Invalid chain hop. Expected one of:\n\
                         - A string referencing a named client_group\n\
                         - A single proxy config with 'address' and 'protocol'\n\
                         - An object with 'pool' key containing a list of proxies/group refs\n\
                         \nParse error: {}",
            e
        ))
    })?;

    Ok(ClientChainHop::Single(ConfigSelection::Config(proxy)))
}
impl serde::ser::Serialize for ClientChainHop {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::ser::Serializer,
    {
        use serde::ser::SerializeMap;

        match self {
            ClientChainHop::Single(ConfigSelection::GroupName(name)) => {
                serializer.serialize_str(name)
            }
            ClientChainHop::Single(ConfigSelection::Config(config)) => config.serialize(serializer),
            ClientChainHop::Pool(selections) => {
                let mut map = serializer.serialize_map(Some(1))?;
                map.serialize_entry("pool", selections)?;
                map.end()
            }
        }
    }
}
