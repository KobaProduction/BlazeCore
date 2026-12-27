//! A retained listener holds one selector per explicit target override.
//! Walk only protocol target slots; similarly named headers, credentials
//! and TLS target names are not editable policies.
use serde_json::Value;

#[derive(Clone, Copy)]
enum Slot {
    Protocol,
    Targets,
    Target,
    Rules,
}

impl Slot {
    fn child(self, parent: &Value, key: &str) -> Option<Self> {
        match (self, key) {
            (Self::Protocol, _) => Self::protocol_child(parent, key),
            (Self::Targets, _) => Some(Self::Target),
            (Self::Target, "protocol") => Some(Self::Protocol),
            (Self::Target, "override_rule" | "override_rules") => Some(Self::Rules),
            _ => None,
        }
    }

    fn protocol_child(parent: &Value, key: &str) -> Option<Self> {
        match (parent["type"].as_str()?, key) {
            ("sudoku_mask" | "xhttp" | "splithttp", "protocol") => Some(Self::Protocol),
            ("websocket" | "ws", "targets" | "target") => Some(if parent[key].is_array() {
                Self::Targets
            } else {
                Self::Target
            }),
            ("tls", "default_tls_target" | "default_target") => Some(Self::Target),
            (
                "tls",
                "tls_targets" | "sni_targets" | "targets" | "shadowtls_targets" | "reality_targets",
            ) => Some(Self::Targets),
            _ => None,
        }
    }

    fn same_field(self, parent: &Value, key: &str, old: &Value, new: Option<&Value>) -> bool {
        new.is_some_and(|new| {
            old == new
                || self
                    .child(parent, key)
                    .is_some_and(|slot| slot.compatible(old, new))
        })
    }

    fn compatible(self, before: &Value, after: &Value) -> bool {
        if before == after {
            return true;
        }
        if matches!(self, Self::Rules) {
            // Moving between inherited and explicit selectors changes which
            // route handle the existing handler holds.
            return explicit(before) && explicit(after);
        }
        match (before, after) {
            (Value::Object(a), Value::Object(b)) if a.len() == b.len() => a
                .iter()
                .all(|(key, old)| self.same_field(before, key, old, b.get(key))),
            (Value::Array(a), Value::Array(b)) if matches!(self, Self::Targets) => {
                a.len() == b.len() && a.iter().zip(b).all(|(x, y)| Self::Target.compatible(x, y))
            }
            _ => false,
        }
    }
}

fn explicit(value: &Value) -> bool {
    !value.is_null() && !value.as_array().is_some_and(Vec::is_empty)
}

pub(super) fn same_protocol(before: &Value, after: &Value) -> bool {
    Slot::Protocol.compatible(before, after)
}

pub(crate) fn editable(mut parent: &Value, path: &[&str]) -> bool {
    let mut slot = Slot::Protocol;
    for &key in path {
        let Some(next) = slot.child(parent, key) else {
            return false;
        };
        if matches!(next, Slot::Rules) {
            return parent.is_object();
        }
        let child = match parent {
            Value::Array(items) => key.parse::<usize>().ok().and_then(|i| items.get(i)),
            _ => parent.get(key),
        };
        let Some(item) = child else {
            return false;
        };
        parent = item;
        slot = next;
    }
    false
}
