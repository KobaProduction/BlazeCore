//! Address placed in an outbound request after routing, independently of proxy bootstrap.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(try_from = "String")]
pub enum TargetStrategy {
    #[default]
    AsIs,
    UseIP,
    UseIPv4,
    UseIPv6,
    UseIPv4v6,
    UseIPv6v4,
    ForceIP,
    ForceIPv4,
    ForceIPv6,
    ForceIPv4v6,
    ForceIPv6v4,
}

impl TargetStrategy {
    const NAMES: [(&'static str, Self); 11] = [
        ("AsIs", Self::AsIs),
        ("UseIP", Self::UseIP),
        ("UseIPv4", Self::UseIPv4),
        ("UseIPv6", Self::UseIPv6),
        ("UseIPv4v6", Self::UseIPv4v6),
        ("UseIPv6v4", Self::UseIPv6v4),
        ("ForceIP", Self::ForceIP),
        ("ForceIPv4", Self::ForceIPv4),
        ("ForceIPv6", Self::ForceIPv6),
        ("ForceIPv4v6", Self::ForceIPv4v6),
        ("ForceIPv6v4", Self::ForceIPv6v4),
    ];

    pub(super) fn is_default(&self) -> bool {
        *self == Self::AsIs
    }
}

impl TryFrom<String> for TargetStrategy {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.is_empty() {
            return Ok(Self::AsIs);
        }
        Self::NAMES
            .into_iter()
            .find_map(|(name, strategy)| value.eq_ignore_ascii_case(name).then_some(strategy))
            .ok_or("unknown target_strategy")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ClientConfig;

    #[test]
    fn outbound_target_strategy_accepts_xray_names_and_defaults() {
        let client = r#"{"protocol":{"type":"socks"},"address":"edge.test:1080"}"#;
        let config: ClientConfig = serde_json::from_str(client).unwrap();
        assert_eq!(config.target_strategy, TargetStrategy::AsIs);
        let mut document = serde_json::to_value(config).unwrap();
        assert!(document.get("target_strategy").is_none());
        for (name, expected) in TargetStrategy::NAMES {
            document["target_strategy"] = name.to_ascii_lowercase().into();
            let config: ClientConfig = serde_json::from_value(document.clone()).unwrap();
            assert_eq!(config.target_strategy, expected);
            assert_eq!(serde_json::to_value(expected).unwrap(), name);
        }
        document["target_strategy"] = "IPOnDemand".into();
        assert!(serde_json::from_value::<ClientConfig>(document).is_err());
    }
}
