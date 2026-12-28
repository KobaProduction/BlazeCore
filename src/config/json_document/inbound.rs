use super::{
    BTreeMap, BTreeSet, Config, Lowerer, Map, PathBuf, Value, child, decode, insert_field,
    optional_field,
};
use crate::config::{
    BindLocation, ConfigSelection, DnsConfig, ServerConfig, ServerProxyConfig, Transport,
};
use crate::option_util::NoneOrSome;
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inbound {
    #[serde(default)]
    internal_inbounds: BTreeMap<String, Value>,
    listen: Option<Value>,
    path: Option<PathBuf>,
    tun: Option<Map<String, Value>>,
    protocol: Option<Value>,
    routing: Option<String>,
    transport: Option<Value>,
    tcp_settings: Option<Value>,
    quic_settings: Option<Value>,
    dns: Option<Value>,
    sniff: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InternalInbound {
    protocol: ServerProxyConfig,
    routing: String,
    #[serde(default)]
    sniff: bool,
    dns: Option<DnsConfig>,
}

impl InternalInbound {
    fn lower(self, owner: &str, name: String) -> Config {
        Config::Server(ServerConfig {
            name: Some(name),
            bind_location: BindLocation::Internal {
                owner: owner.to_owned(),
            },
            transport: Transport::Tcp,
            tcp_settings: None,
            quic_settings: None,
            protocol: self.protocol,
            rules: NoneOrSome::One(ConfigSelection::GroupName(self.routing)),
            sniff: self.sniff,
            dns: self.dns,
        })
    }
}

impl Lowerer<'_> {
    pub(super) fn lower_inbounds(
        &mut self,
        inbounds: BTreeMap<String, Value>,
        policies: &BTreeSet<String>,
    ) -> Result<(), String> {
        let mut names = inbounds.keys().cloned().collect::<BTreeSet<_>>();
        for (name, value) in inbounds {
            let path = child("/inbounds", &name);
            let mut inbound: Inbound = decode(value, &path)?;
            let children = std::mem::take(&mut inbound.internal_inbounds);
            if !children.is_empty() {
                if inbound.listen.is_none() || name.trim().is_empty() {
                    return Err(format!("expected_internal_inbound_owner at {path}"));
                }
                self.lower_internal(&name, children, policies, &mut names)?;
            }
            self.emit(inbound.lower(name, policies, &path)?, &path);
        }
        Ok(())
    }
    fn lower_internal(
        &mut self,
        owner: &str,
        children: BTreeMap<String, Value>,
        policies: &BTreeSet<String>,
        names: &mut BTreeSet<String>,
    ) -> Result<(), String> {
        let prefix = child(&child("/inbounds", owner), "internal_inbounds");
        for (name, value) in children {
            let path = child(&prefix, &name);
            if name.trim().is_empty() || name.trim() != name || !names.insert(name.clone()) {
                return Err(format!("invalid_or_duplicate_config_name at {path}"));
            }
            let inbound: InternalInbound = decode(value, &path)?;
            validate_policy(&inbound.routing, policies, &child(&path, "routing"))?;
            self.emit(inbound.lower(owner, name), &path);
        }
        Ok(())
    }
}

fn validate_policy(policy: &str, policies: &BTreeSet<String>, path: &str) -> Result<(), String> {
    if policies.contains(policy) || matches!(policy, "allow-all-direct" | "block-all") {
        Ok(())
    } else {
        Err(format!("unknown_routing_policy at {path}"))
    }
}

struct InboundRoute {
    name: String,
    routing: String,
}

impl Inbound {
    fn lower(
        mut self,
        name: String,
        policies: &BTreeSet<String>,
        path: &str,
    ) -> Result<Config, String> {
        let routing = self
            .routing
            .take()
            .ok_or_else(|| format!("missing_routing_policy at {path}/routing"))?;
        validate_policy(&routing, policies, &child(path, "routing"))?;
        if let Some(tun) = self.tun.take() {
            return self.lower_tun(InboundRoute { name, routing }, tun, policies, path);
        }
        self.validate_bind(path)?;
        let record = self.record(name, routing, path)?;
        decode(Value::Object(record), path).map(Config::Server)
    }

    fn validate_bind(&self, path: &str) -> Result<(), String> {
        let has_listen = self.listen.is_some();
        let has_path = self.path.is_some();
        let wireguard = self
            .protocol
            .as_ref()
            .and_then(|protocol| protocol.get("type"))
            .and_then(Value::as_str)
            == Some("wireguard");
        if (has_listen && has_path) || (!has_listen && !has_path && !wireguard) {
            return Err(format!("expected_inbound_bind at {path}"));
        }
        Ok(())
    }

    fn record(
        self,
        name: String,
        routing: String,
        path: &str,
    ) -> Result<Map<String, Value>, String> {
        let protocol = self
            .protocol
            .ok_or_else(|| format!("missing_inbound_protocol at {path}/protocol"))?;
        let mut fields =
            Map::from_iter([("name".into(), name.into()), ("protocol".into(), protocol)]);
        optional_field(&mut fields, "address", self.listen);
        optional_field(&mut fields, "path", self.path.map(|p| json!(p)));
        fields.insert("rules".into(), routing.into());
        optional_field(&mut fields, "transport", self.transport);
        optional_field(&mut fields, "tcp_settings", self.tcp_settings);
        optional_field(&mut fields, "quic_settings", self.quic_settings);
        optional_field(&mut fields, "dns", self.dns);
        optional_field(&mut fields, "sniff", self.sniff.map(Value::Bool));
        Ok(fields)
    }

    fn lower_tun(
        self,
        route: InboundRoute,
        mut tun: Map<String, Value>,
        policies: &BTreeSet<String>,
        path: &str,
    ) -> Result<Config, String> {
        let InboundRoute { name, routing } = route;
        self.check_tun_options(path)?;
        let tun_path = child(path, "tun");
        lower_packet_policy(&mut tun, policies, &tun_path)?;
        insert_field(&mut tun, "name", Value::String(name), &tun_path)?;
        insert_field(&mut tun, "rules", Value::String(routing), &tun_path)?;
        if let Some(dns) = self.dns {
            insert_field(&mut tun, "dns", dns, &tun_path)?;
        }
        if let Some(sniff) = self.sniff {
            insert_field(&mut tun, "sniff", Value::Bool(sniff), &tun_path)?;
        }
        decode(Value::Object(tun), &tun_path).map(Config::TunServer)
    }

    fn check_tun_options(&self, path: &str) -> Result<(), String> {
        if self.listen.is_some()
            || self.path.is_some()
            || self.protocol.is_some()
            || self.transport.is_some()
            || self.tcp_settings.is_some()
            || self.quic_settings.is_some()
        {
            return Err(format!("unexpected_tun_listener_option at {path}"));
        }
        Ok(())
    }
}

fn lower_packet_policy(
    tun: &mut Map<String, Value>,
    policies: &BTreeSet<String>,
    tun_path: &str,
) -> Result<(), String> {
    if tun.contains_key("packet_rules") || tun.contains_key("rule") {
        return Err(format!("invalid_config_field at {tun_path}"));
    }
    if let Some(packet) = tun.remove("packet_routing") {
        let packet_path = child(tun_path, "packet_routing");
        let policy = packet
            .as_str()
            .ok_or_else(|| format!("invalid_routing_policy at {packet_path}"))?;
        validate_policy(policy, policies, &packet_path)?;
        tun.insert("packet_rules".into(), packet);
    }
    Ok(())
}
