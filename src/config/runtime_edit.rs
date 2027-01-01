//! The management API can edit a restricted subset of the expanded JSON document.

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use std::io;

const MAX_EDITS: usize = 256;
const MAX_POINTER_BYTES: usize = 1024;

#[derive(Clone, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Edit {
    Set { path: String, value: Value },
    Remove { path: String },
}

pub(crate) fn decode_request<T: DeserializeOwned>(body: &[u8]) -> Option<T> {
    let source = std::str::from_utf8(body).ok()?;
    serde_json::from_value(super::presets::parse_json(source).ok()?).ok()
}

impl Edit {
    pub(crate) fn apply_all(document: &mut Value, edits: Vec<Self>) -> io::Result<()> {
        if edits.is_empty() || edits.len() > MAX_EDITS {
            return Err(invalid("expected between 1 and 256 configuration edits"));
        }
        for edit in edits {
            edit.apply(document)?;
        }
        Ok(())
    }

    fn apply(self, document: &mut Value) -> io::Result<()> {
        let (path, value) = match self {
            Self::Set { path, value } => (path, Some(value)),
            Self::Remove { path } => (path, None),
        };
        let keys = pointer(&path)?;
        let path: Vec<&str> = keys.iter().map(String::as_str).collect();
        if !allowed(document, &path) && !setting_proxy_users(document, &path, value.as_ref()) {
            return Err(invalid("configuration path is not editable"));
        }
        if value.is_some() && matches!(path.as_slice(), ["settings", "anti_dpi_profiles", _]) {
            ensure_profile_map(document)?;
        }
        let (field, parents) = path.split_last().ok_or_else(missing)?;
        let parent = descend(document, parents)?;
        match parent {
            Value::Object(object) => edit_object(object, field, value),
            Value::Array(array) => edit_array(array, field, value),
            _ => Err(missing()),
        }
    }
}

fn descend<'a>(document: &'a mut Value, parents: &[&str]) -> io::Result<&'a mut Value> {
    parents.iter().try_fold(document, |parent, key| {
        match parent {
            Value::Object(object) => object.get_mut(*key),
            Value::Array(array) => index(key).and_then(|index| array.get_mut(index)),
            _ => None,
        }
        .ok_or_else(missing)
    })
}

fn setting_proxy_users(document: &Value, path: &[&str], value: Option<&Value>) -> bool {
    let ["inbounds", tag, "protocol", "users"] = path else {
        return false;
    };
    value.is_some_and(Value::is_array)
        && matches!(
            protocol(document, "inbounds", tag),
            Some("http" | "socks" | "socks5" | "mixed" | "socks+http" | "http+socks")
        )
}

fn editable_protocol(document: &Value, section: &str, name: &str, rest: &[&str]) -> bool {
    if section == "inbounds"
        && super::runtime_change::overrides::editable(&document[section][name]["protocol"], rest)
    {
        return true;
    }
    rest.first().is_some_and(|field| *field != "type")
        && protocol(document, section, name) == Some("wireguard")
}
fn allowed(document: &Value, path: &[&str]) -> bool {
    match path {
        [
            section @ ("inbounds" | "outbounds"),
            name,
            "protocol",
            rest @ ..,
        ] => editable_protocol(document, section, name, rest),
        [
            "routing" | "rule_sets" | "dns" | "groups" | "chains" | "probes",
            ..,
        ] => true,
        ["outbounds" | "inbounds", _] => true,
        ["inbounds", _, "listen" | "routing" | "dns" | "tun", ..] => true,
        ["outbounds", _, "server"] => true,
        ["outbounds", name, "anti_dpi", ..] => {
            protocol(document, "outbounds", name) == Some("direct")
        }
        ["settings", "anti_dpi_profiles", _, ..] => true,
        _ => false,
    }
}

fn protocol<'a>(document: &'a Value, section: &str, name: &str) -> Option<&'a str> {
    protocol_type(document.get(section)?.get(name)?)
}

fn protocol_type(record: &Value) -> Option<&str> {
    record.get("protocol")?.get("type")?.as_str()
}

fn ensure_profile_map(document: &mut Value) -> io::Result<()> {
    object_entry(document, "settings")?
        .entry("anti_dpi_profiles")
        .or_insert_with(|| Value::Object(Map::new()));
    Ok(())
}

fn object_entry<'a>(parent: &'a mut Value, key: &str) -> io::Result<&'a mut Map<String, Value>> {
    let entry = parent
        .as_object_mut()
        .ok_or_else(missing)?
        .entry(key)
        .or_insert_with(|| Value::Object(Map::new()));
    if entry.is_null() {
        *entry = Value::Object(Map::new());
    }
    entry.as_object_mut().ok_or_else(missing)
}

fn pointer(path: &str) -> io::Result<Vec<String>> {
    path.strip_prefix('/')
        .filter(|_| path.len() <= MAX_POINTER_BYTES)
        .ok_or_else(|| invalid("invalid configuration path"))?
        .split('/')
        .map(pointer_key)
        .collect()
}

fn pointer_key(key: &str) -> io::Result<String> {
    let mut segments = key.split('~');
    let mut result = segments.next().unwrap_or_default().to_owned();
    for segment in segments {
        match segment.as_bytes().first() {
            Some(b'0') => result.push('~'),
            Some(b'1') => result.push('/'),
            _ => return Err(invalid("invalid configuration path escape")),
        }
        result.push_str(&segment[1..]);
    }
    Ok(result)
}

fn edit_object(object: &mut Map<String, Value>, key: &str, value: Option<Value>) -> io::Result<()> {
    match value {
        Some(value) => {
            object.insert(key.into(), value);
            Ok(())
        }
        None => object.remove(key).map(|_| ()).ok_or_else(missing),
    }
}

fn edit_array(array: &mut Vec<Value>, key: &str, value: Option<Value>) -> io::Result<()> {
    if key == "-" {
        array.push(value.ok_or_else(missing)?);
        return Ok(());
    }
    let position = index(key)
        .filter(|position| *position < array.len())
        .ok_or_else(missing)?;
    match value {
        Some(value) => array[position] = value,
        None => {
            array.remove(position);
        }
    }
    Ok(())
}

fn index(key: &str) -> Option<usize> {
    if (key == "0" || !key.starts_with('0')) && key.bytes().all(|byte| byte.is_ascii_digit()) {
        key.parse().ok()
    } else {
        None
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn missing() -> io::Error {
    invalid("configuration path does not exist")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn runtime_config_edit_reaches_inline_wireguard_and_uses_pointer_keys() {
        let mut document = json!({
            "groups": {"east/west": {"client_chains": [
                {"chain": [{"address": "127.0.0.1:42", "protocol": {"type": "wireguard",
                    "amnezia": {"version": "3.1", "h1": 201}}}]}
            ]}}
        });
        let path = "/groups/east~1west/client_chains/0/chain/0/protocol/amnezia/h1";
        let changes = vec![Edit::Set {
            path: path.into(),
            value: json!(301),
        }];
        Edit::apply_all(&mut document, changes).unwrap();
        assert_eq!(document.pointer(path), Some(&json!(301)));
    }

    #[test]
    fn runtime_config_edit_accepts_peer_append_and_denies_widening_scope() {
        let mut document = json!({
            "inbounds": {"wg": {"protocol": {"type": "wireguard", "peers": []}}},
            "outbounds": {"other": {"protocol": {"type": "vless"}}}
        });
        let peer = Edit::Set {
            path: "/inbounds/wg/protocol/peers/-".into(),
            value: json!({"public_key": "test-key"}),
        };
        Edit::apply_all(&mut document, vec![peer]).unwrap();
        assert_eq!(
            document["inbounds"]["wg"]["protocol"]["peers"][0]["public_key"],
            "test-key"
        );

        assert_restrictions(&mut document);
    }

    fn assert_restrictions(document: &mut Value) {
        for path in [
            "/inbounds/wg/protocol/type",
            "/outbounds/other/protocol/private_key",
            "/settings/anti_dpi_profiles",
            "/settings/linux_wireguard/peers",
            "/settings/anti_dpi_profiles/name~2",
        ] {
            let edit = Edit::Remove { path: path.into() };
            assert!(Edit::apply_all(document, vec![edit]).is_err());
        }
    }
}
