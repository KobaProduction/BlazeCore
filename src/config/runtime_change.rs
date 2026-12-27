//! Candidate creation and change classification shared by both runtime hosts.
use super::{ConfigCandidate, ConfigSource};
use serde_json::Value;
use std::{io, sync::Arc};

pub(super) mod overrides;

#[derive(Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum FlowPolicy {
    #[default]
    Recheck,
    Drain,
    Close,
}

pub(crate) enum Change {
    Patch(Vec<crate::config::runtime_edit::Edit>),
    Replace(serde_json::Value),
    Rollback,
    Revert,
}

impl Change {
    pub(crate) async fn prepare(
        self,
        active: Arc<ConfigSource>,
        previous: Option<Arc<ConfigSource>>,
        baseline: Option<Arc<ConfigSource>>,
    ) -> io::Result<ConfigCandidate> {
        let missing = || io::Error::other("no matching configuration snapshot");
        let source = match self {
            Self::Patch(edits) => return ConfigCandidate::edited(active, edits).await,
            Self::Replace(document) => {
                Arc::new(super::blocking_compile(move || active.replacement(document)).await?)
            }
            Self::Rollback => previous.ok_or_else(missing)?,
            Self::Revert => baseline.ok_or_else(missing)?,
        };
        ConfigCandidate::from_active_source(source).await
    }
}

pub(crate) fn sections(doc: &Value) -> Vec<&str> {
    doc.as_object()
        .into_iter()
        .flat_map(|m| m.keys())
        .map(String::as_str)
        .collect()
}

pub(crate) fn changes<'a>(
    before: &'a Value,
    after: &'a Value,
) -> std::collections::BTreeSet<&'a str> {
    sections(before)
        .into_iter()
        .chain(sections(after))
        .filter(|k| before.get(*k) != after.get(*k))
        .collect()
}

pub(crate) fn activation_conflicts(before: &Value, after: &Value) -> Vec<String> {
    let fields = incompatible(before, after);
    if before == after || !fields.is_empty() {
        return fields;
    }
    let inbounds = &before["inbounds"];
    sections(inbounds)
        .into_iter()
        .filter(|name| {
            let tun = &inbounds[*name]["tun"];
            tun.is_object() && tun["stack"].as_str().is_some_and(|stack| stack != "flow")
        })
        .map(|name| format!("/inbounds/{}/tun/stack", escape(name)))
        .collect()
}

/// Routing, sniffing and resolver policies are acquired at flow creation.
/// A change to framing, credentials, bind addresses or certificates must
/// go through the listener reservation lifecycle.
pub(crate) fn same_listeners(before: &Value, after: &Value) -> bool {
    if before["certificates"] != after["certificates"]
        || (before["managed_access"] == "tagged") != (after["managed_access"] == "tagged")
    {
        return false;
    }
    let old = &before["inbounds"];
    let new = &after["inbounds"];
    changes(old, new).into_iter().all(|name| {
        let device = |row: &Value| row.is_null() || row["protocol"]["type"] == "wireguard";
        (device(&old[name]) && device(&new[name])) || same_binding(&old[name], &new[name])
    })
}

pub(crate) fn same_binding(old: &Value, new: &Value) -> bool {
    old.is_object()
        && new.is_object()
        && changes(old, new).into_iter().all(|key| match key {
            "routing" | "dns" | "sniff" => true,
            "protocol" => overrides::same_protocol(&old[key], &new[key]),
            _ => false,
        })
}

fn incompatible(before: &Value, after: &Value) -> Vec<String> {
    let mut fields = Vec::new();
    for path in [
        "/management",
        "/settings/windows_wireguard",
        "/settings/linux_wireguard",
    ] {
        if before.pointer(path) != after.pointer(path) {
            fields.push(path.to_owned());
        }
    }
    let old = &before["inbounds"];
    let new = &after["inbounds"];
    for name in changes(old, new) {
        tun_conflicts(name, &old[name]["tun"], &new[name]["tun"], &mut fields);
    }
    fields
}

fn tun_conflicts(name: &str, old: &Value, new: &Value, fields: &mut Vec<String>) {
    if old == new {
        return;
    }
    let path = format!("/inbounds/{}/tun", escape(name));
    if old.is_object() && new.is_object() {
        fields.extend(
            changes(old, new)
                .into_iter()
                .map(|key| format!("{path}/{}", escape(key))),
        );
    } else {
        fields.push(path);
    }
}

fn escape(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

#[cfg(test)]
mod tests {
    use super::super::runtime_edit::Edit;
    use super::*;
    use serde_json::json;

    const TARGET: &str = "/inbounds/gate/protocol/tls_targets/example.org/protocol/targets/0";
    fn nested_config() -> Value {
        json!({"inbounds":{"gate":{"protocol":{
            "type":"tls", "tls_targets":{"example.org":{"protocol":{
                "type":"websocket","targets":[
                    {"protocol":{"type":"socks"},"override_rules":"main",
                     "matching_headers":{"override_rules":"unchanged"}},
                    {"protocol":{"type":"socks"}}
                ]
            }}}
        }}}})
    }

    fn edit(suffix: &str, value: Value) -> Edit {
        Edit::Set {
            path: format!("{TARGET}/{suffix}"),
            value,
        }
    }

    #[test]
    fn runtime_config_edit_retains_nested_overrides_not_listener_changes() {
        let before = nested_config();
        let mut next = before.clone();
        let change = edit("override_rules", json!("block-all"));
        Edit::apply_all(&mut next, vec![change]).unwrap();
        assert_ne!(before, next);
        assert!(same_listeners(&before, &next));
        assert!(same_listeners(&next, &before));
        for field in ["matching_headers/override_rules", "protocol/type"] {
            let change = edit(field, json!("different"));
            assert!(Edit::apply_all(&mut next, vec![change]).is_err());
            let mut rebound = next.clone();
            *rebound.pointer_mut(&format!("{TARGET}/{field}")).unwrap() = json!("different");
            assert!(!same_listeners(&before, &rebound));
        }

        Edit::apply_all(&mut next, vec![edit("override_rules", json!([]))]).unwrap();
        assert!(!same_listeners(&before, &next));
        assert!(!same_listeners(&next, &before));
    }

    #[test]
    fn runtime_config_retains_flow_tun_but_rejects_packet_stack_and_mtu_changes() {
        let before = json!({"inbounds":{"a/b":{"tun":{"mtu":1400}}}});
        assert!(activation_conflicts(&before, &before).is_empty());
        let mut after = before.clone();
        after["routing"] = json!({});
        assert!(activation_conflicts(&before, &after).is_empty());
        let raw = json!({"inbounds":{"t":{"tun":{"stack":"raw_ip"}}}});
        let mut next = raw.clone();
        next["routing"] = json!({});
        assert_eq!(activation_conflicts(&raw, &next), ["/inbounds/t/tun/stack"]);
        after["inbounds"]["a/b"]["tun"]["mtu"] = json!(1350);
        assert_eq!(
            activation_conflicts(&before, &after),
            ["/inbounds/a~1b/tun/mtu"]
        );
    }

    #[test]
    fn runtime_config_diff_rejects_interface_and_control_edits_together() {
        let before = json!({"inbounds":{"a/b":{"tun":{"mtu":1400}}},"management":{"listeners":{}}});
        let mut after = before.clone();
        after["inbounds"]["a/b"]["tun"]["mtu"] = json!(1300);
        after["management"] = json!({});
        after["routing"] = json!({});
        assert_eq!(
            incompatible(&before, &after),
            ["/management", "/inbounds/a~1b/tun/mtu"]
        );
        assert_eq!(
            changes(&before, &after).into_iter().collect::<Vec<_>>(),
            ["inbounds", "management", "routing"]
        );
    }
}
