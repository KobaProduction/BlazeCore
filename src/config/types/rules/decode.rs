use super::*;
use serde::de::Error;
use serde_json::{Map, Value};
// Temporary struct with all known fields for RuleConfig
// This avoids #[serde(flatten)] and gives better error messages
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFields {
    #[serde(alias = "masks", alias = "mask")]
    conditions: serde_json::Value,
    #[serde(default)]
    no_resolve: bool,
    anti_dpi: Option<crate::config::anti_dpi::ProfileBinding>,
    #[serde(default)]
    require_anti_dpi: bool,
    anti_dpi_auto: Option<Box<AutoProfileConfig>>,
    // Action fields (from RuleActionConfig)
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    override_address: Option<String>,
    /// Legacy field - will be converted to client_chains
    #[serde(alias = "client_proxy", default)]
    client_proxies: NoneOrSome<ConfigSelection<ClientConfig>>,
    /// New field: multiple chains for round-robin selection
    /// Alias: client_chain (singular) for backward compatibility
    #[serde(alias = "client_chain", default)]
    client_chains: NoneOrSome<ClientChain>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionFields {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    override_address: Option<String>,
    /// Legacy field - will be converted to client_chains
    #[serde(alias = "client_proxy", default)]
    client_proxies: NoneOrSome<ConfigSelection<ClientConfig>>,
    /// New field: multiple chains for round-robin selection
    /// Alias: client_chain (singular) for backward compatibility
    #[serde(alias = "client_chain", default)]
    client_chains: NoneOrSome<ClientChain>,
}

impl<'de> Deserialize<'de> for RuleConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let mut value = Value::deserialize(deserializer)?;
        let fields = value.as_object_mut().ok_or_else(|| {
            D::Error::custom("a policy rule requires a mapping with conditions, masks, or a source")
        })?;
        normalize_source(fields).map_err(D::Error::custom)?;
        let mut rule: RuleFields = serde_json::from_value(value).map_err(D::Error::custom)?;
        let criteria = rule.take_criteria::<D::Error>()?;
        let action = ActionFields::from(rule).into_action::<D::Error>()?;
        Ok(Self { criteria, action })
    }
}

fn normalize_source(fields: &mut Map<String, Value>) -> Result<(), &'static str> {
    let matching_fields = ["conditions", "masks", "mask"]
        .iter()
        .filter(|key| fields.contains_key(**key))
        .count();
    if matching_fields > 1 {
        return Err("a rule must specify only one of conditions, masks, or mask");
    }
    if fields.contains_key("path") || fields.contains_key("url") {
        if matching_fields != 0 {
            return Err("a flat rule source cannot also specify conditions, masks, or mask");
        }
        nest_source(fields);
    }
    Ok(())
}
fn nest_source(fields: &mut Map<String, Value>) {
    let mut source = serde_json::Map::new();
    for key in [
        "path",
        "url",
        "format",
        "behavior",
        "code",
        "attributes",
        "download",
        "update_interval",
    ] {
        if let Some(value) = fields.remove(key) {
            source.insert(key.into(), value);
        }
    }
    fields.insert("conditions".into(), serde_json::Value::Object(source));
}

impl RuleFields {
    fn take_criteria<E: Error>(&mut self) -> Result<RuleCriteria, E> {
        if self.require_anti_dpi && self.anti_dpi.is_none() {
            return Err(E::custom("require_anti_dpi needs an explicit strategy"));
        }
        let expression = Expression::from_config(self.conditions.take()).map_err(E::custom)?;
        let required = self.require_anti_dpi;
        let anti_dpi = self
            .anti_dpi
            .take()
            .map(|binding| Box::new(AntiDpiProfileRef::for_rule(binding, required)));
        Ok(RuleCriteria {
            expression,
            no_resolve: self.no_resolve,
            anti_dpi,
            anti_dpi_auto: self.anti_dpi_auto.take(),
            ..RuleCriteria::default()
        })
    }
}
impl From<RuleFields> for ActionFields {
    fn from(rule: RuleFields) -> Self {
        Self {
            action: rule.action,
            override_address: rule.override_address,
            client_chains: rule.client_chains,
            client_proxies: rule.client_proxies,
        }
    }
}

impl<'de> Deserialize<'de> for RuleActionConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        ActionFields::deserialize(deserializer)?.into_action()
    }
}
impl ActionFields {
    fn into_action<E: Error>(self) -> Result<RuleActionConfig, E> {
        match self.action.as_deref().unwrap_or("allow") {
            "block" => Ok(RuleActionConfig::Block),
            "allow" => {
                let override_address = self
                    .override_address
                    .as_deref()
                    .map(parse_address::<E>)
                    .transpose()?;
                let client_chains = convert_legacy_proxies(self.client_proxies, self.client_chains)
                    .map_err(E::custom)?;
                Ok(RuleActionConfig::Allow {
                    override_address,
                    client_chains,
                })
            }
            other => Err(E::custom(format!(
                "invalid action '{other}': expected 'allow' or 'block'"
            ))),
        }
    }
}
fn parse_address<E: Error>(address: &str) -> Result<NetLocation, E> {
    NetLocation::from_str(address, Some(0)).map_err(|_| {
        E::custom(format!(
            "invalid override_address '{address}': expected format like 'host:port' or 'host'"
        ))
    })
}

fn convert_legacy_proxies(
    proxies: NoneOrSome<ConfigSelection<ClientConfig>>,
    chains: NoneOrSome<ClientChain>,
) -> Result<NoneOrSome<ClientChain>, &'static str> {
    if proxies.is_empty() {
        return Ok(if chains.is_empty() {
            NoneOrSome::Unspecified
        } else {
            chains
        });
    }
    if !chains.is_empty() {
        return Err(
            "cannot specify both 'client_proxies' and 'client_chains'/'client_chain' in the same rule. \
             'client_proxies' is deprecated - please use 'client_chains' instead.",
        );
    }
    Ok(NoneOrSome::One(legacy_chain(proxies)))
}
fn legacy_chain(proxies: NoneOrSome<ConfigSelection<ClientConfig>>) -> ClientChain {
    log::warn!(
        "client_proxy/client_proxies is deprecated; use client_chain/client_chains. \
         Preserve a proxy list's alternatives with {{chain: [{{pool: [a, b]}}]}}; \
         a bare [a, b] specifies sequential hops."
    );
    let proxies = proxies.into_vec();
    let hop = if proxies.len() == 1 {
        ClientChainHop::Single(proxies.into_iter().next().unwrap())
    } else {
        ClientChainHop::Pool(OneOrSome::Some(proxies))
    };
    ClientChain {
        hops: OneOrSome::One(hop),
    }
}
