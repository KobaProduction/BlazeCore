use super::*;

pub(super) fn expected(
    policy: &Value,
    indices: &std::collections::BTreeMap<String, u32>,
) -> io::Result<Value> {
    let commands = policy["nftables"]
        .as_array()
        .ok_or_else(|| io::Error::other("invalid native nft policy"))?;
    normalize(
        json!({"nftables":commands.iter().map(|c| c.get("create").or_else(|| c.get("add")).unwrap().clone()).collect::<Vec<_>>()}),
        indices,
    )
}
pub(super) fn normalize(
    mut document: Value,
    indices: &std::collections::BTreeMap<String, u32>,
) -> io::Result<Value> {
    let entries = document["nftables"]
        .as_array_mut()
        .ok_or_else(|| io::Error::other("invalid native nft readback"))?;
    entries.retain(|entry| entry.get("metainfo").is_none());
    for entry in entries.iter_mut() {
        normalize_entry(entry, indices);
    }
    entries.sort_by_key(entry_key);
    Ok(document)
}

fn normalize_entry(entry: &mut Value, indices: &Indices) {
    for kind in ["table", "chain", "rule"] {
        if let Some(object) = entry.get_mut(kind).and_then(Value::as_object_mut) {
            object.remove("handle");
        }
    }
    if let Some(expr) = entry
        .get_mut("rule")
        .and_then(|r| r.get_mut("expr"))
        .and_then(Value::as_array_mut)
    {
        normalize_expressions(expr, indices);
    }
}

fn entry_key(entry: &Value) -> (u8, String) {
    if entry.get("table").is_some() {
        (0, String::new())
    } else if let Some(chain) = entry.get("chain") {
        (1, chain["name"].as_str().unwrap_or("").to_owned())
    } else {
        (2, entry["rule"]["chain"].as_str().unwrap_or("").to_owned())
    }
}

fn normalize_expressions(expr: &mut Vec<Value>, indices: &std::collections::BTreeMap<String, u32>) {
    let protocols: Vec<_> = expr
        .iter()
        .filter_map(|e| {
            e["match"]["left"]["payload"]["protocol"]
                .as_str()
                .map(str::to_owned)
        })
        .collect();
    expr.retain(|e| !implied_protocol(&e["match"], &protocols));
    for m in expr.iter_mut().filter_map(|e| e.get_mut("match")) {
        normalize_interface(m, indices);
        normalize_host(m);
    }
}
fn implied_protocol(m: &Value, protocols: &[String]) -> bool {
    let key = m["left"]["meta"]["key"].as_str();
    let implied = match (key, m["right"].as_str()) {
        (Some("nfproto"), Some("ipv4")) => Some("ip"),
        (Some("nfproto"), Some("ipv6")) => Some("ip6"),
        (Some("l4proto"), Some("udp")) => Some("udp"),
        (Some("l4proto"), Some("ipv6-icmp")) => Some("icmpv6"),
        _ => None,
    };
    m["op"] == "==" && implied.is_some_and(|p| protocols.iter().any(|other| other == p))
}
fn normalize_interface(m: &mut Value, indices: &Indices) {
    if matches!(m["left"]["meta"]["key"].as_str(), Some("iif" | "oif"))
        && let Some(index) = m["right"].as_str().and_then(|name| {
            indices
                .get(name)
                .copied()
                .or_else(|| name.parse::<u32>().ok().filter(|n| n.to_string() == name))
        })
    {
        m["right"] = json!(index);
    }
}
fn normalize_host(m: &mut Value) {
    if let Some(prefix) = m["right"].get("prefix") {
        let host = prefix["addr"]
            .as_str()
            .and_then(|addr| addr.parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| prefix["len"] == if ip.is_ipv4() { 32 } else { 128 });
        if host {
            m["right"] = prefix["addr"].clone();
        }
    }
}
