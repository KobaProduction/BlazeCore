use super::*;
use serde::de::Error;
use serde_json::Value;

pub(super) fn policy_rules<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<OneOrSome<RuleConfig>, D::Error> {
    let value = Value::deserialize(deserializer)?;
    let Value::Array(values) = value else {
        return policy(value, "rules").map(OneOrSome::One);
    };
    if values.is_empty() {
        return Err(Error::custom("rule group cannot be empty"));
    }
    values
        .into_iter()
        .enumerate()
        .map(|(index, value)| policy(value, &format!("rules[{index}]")))
        .collect::<Result<Vec<_>, _>>()
        .map(OneOrSome::Some)
}
fn policy<E: Error>(value: Value, context: &str) -> Result<RuleConfig, E> {
    let policy = if value.is_string() {
        Err(serde_json::Error::custom(
            "action-free file sources moved to rule_source_group; rule_group requires policy objects",
        ))
    } else {
        serde_json::from_value(value)
    };
    policy.map_err(|error| E::custom(format!("{context}: {error}")))
}
pub(super) fn source_rules<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<crate::rules::Expression>, D::Error> {
    match Value::deserialize(deserializer)? {
        Value::Array(values) if values.is_empty() => {
            Err(Error::custom("rule source group cannot be empty"))
        }
        Value::Array(values) => values
            .into_iter()
            .enumerate()
            .map(|(index, value)| source_rule(value, &format!("rules[{index}]")))
            .collect(),
        value => Ok(vec![source_rule::<D::Error>(value, "rules")?]),
    }
}
fn source_rule<E: Error>(value: Value, context: &str) -> Result<crate::rules::Expression, E> {
    match value {
        Value::String(path) => Ok(crate::rules::Expression::Source(
            crate::rule_set::RuleSource::from_path(path.into()),
        )),
        value => crate::rules::Expression::from_config(value)
            .map_err(|error| E::custom(format!("{context}: {error}"))),
    }
}
pub(super) fn serialize_source_rules<S: serde::Serializer>(
    rules: &[crate::rules::Expression],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serde_json::to_value(rules)
        .map_err(serde::ser::Error::custom)?
        .serialize(serializer)
}
