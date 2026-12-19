use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

use super::{Config, presets};
use presets::child;

const NAMED_SECTIONS: &[&str] = &[
    "/inbounds",
    "/outbounds",
    "/routing",
    "/presets",
    "/chains",
    "/groups",
    "/probes",
    "/rule_sets",
    "/certificates",
    "/dns",
    "/dns/groups",
    "/management",
    "/management/listeners",
];

const DIRECT_OPTIONS: &[&str] = &[
    "anti_dpi",
    "max_segment_size",
    "receive_window_clamp",
    "udp_dont_fragment",
    "udp_allow_ipv4_fragmentation",
    "udp_ipv4_option_padding_bytes",
    "udp_hop_limit",
    "udp_hop_limit_datagrams",
    "tcp_hop_limit",
    "tcp_user_timeout_ms",
    "tcp_notsent_lowat_bytes",
    "ip_family",
    "tcp_inspection_timeout_ms",
    "tcp_inspection_max_bytes",
    "tcp_reject_before_dial",
];

#[derive(Default)]
pub(super) struct Batch {
    root: Map<String, Value>,
    origins: BTreeMap<String, PathBuf>,
}

impl Batch {
    pub(super) fn add(&mut self, input: &str, file: Option<&Path>) -> Result<(), String> {
        let mut document = presets::parse_document(input).map_err(|error| error.to_string())?;
        document.remove("version");
        merge(&mut self.root, document, "", file, &mut self.origins)
    }

    #[cfg(any(test, target_os = "android", target_os = "ios", feature = "ffi"))]
    pub(super) fn compile(self) -> Result<Vec<Config>, String> {
        self.resolve()?.compile()
    }

    pub(super) fn resolve(mut self) -> Result<Source, String> {
        self.root.insert("version".into(), Value::from(1));
        let original = Some(std::sync::Arc::new(Value::Object(self.root.clone())));
        let (mut document, provenance) =
            presets::expand_document(Value::Object(self.root), &self.origins)
                .map_err(|error| error.to_string())?;
        anchor_literal_paths(&mut document, &provenance)?;
        Ok(Source {
            original,
            document,
            origins: self.origins,
        })
    }
}

#[derive(Clone, PartialEq)]
pub(crate) struct Source {
    original: Option<std::sync::Arc<Value>>,
    document: Value,
    origins: BTreeMap<String, PathBuf>,
}

impl Source {
    pub(crate) fn original(&self) -> Option<&Value> {
        self.original.as_deref()
    }

    pub(crate) fn from_file_text(text: &str, path: &Path) -> std::io::Result<Self> {
        let mut batch = Batch::default();
        batch
            .add(text, Some(path))
            .map_err(super::invalid_document)?;
        batch.resolve().map_err(super::invalid_document)
    }

    pub(crate) fn document(&self) -> &Value {
        &self.document
    }

    pub(crate) fn replacement(&self, input: Value) -> std::io::Result<Self> {
        let mut batch = Batch::default();
        batch
            .add(&input.to_string(), None)
            .map_err(super::invalid_document)?;
        let mut source = batch.resolve().map_err(super::invalid_document)?;
        if source.document.get("management").is_none()
            && let Some(control) = self.document.get("management")
        {
            source.document["management"] = control.clone();
            if let Some(raw) = source.original.as_mut() {
                std::sync::Arc::make_mut(raw)["management"] = control.clone();
            }
        }
        Ok(source)
    }

    pub(super) fn compile(&self) -> Result<Vec<Config>, String> {
        let document = Document::deserialize(&self.document)
            .map_err(|_| "invalid_config_field at #".to_owned())?;
        let mode = document.managed_access;
        let configs = Lowerer::new(&self.origins).lower(document)?;
        if mode == ManagedAccessMode::Tagged {
            Self::checked_managed_access_tags(&configs)?;
        }
        Ok(configs)
    }

    pub(super) fn managed_access_tags(
        &self,
        configs: &[Config],
    ) -> Result<Option<Vec<ValidatedInboundTag>>, String> {
        if !self.has_tagged_managed_access() {
            return Ok(None);
        }
        Self::checked_managed_access_tags(configs).map(Some)
    }

    pub(super) fn has_tagged_managed_access(&self) -> bool {
        self.document["managed_access"] == "tagged"
    }

    fn checked_managed_access_tags(configs: &[Config]) -> Result<Vec<ValidatedInboundTag>, String> {
        let mut tags = Vec::new();
        for server in configs.iter().filter_map(|config| match config {
            Config::Server(server) => Some(server),
            _ => None,
        }) {
            if scoped_managed_vless(&server.protocol)? {
                tags.push(ValidatedInboundTag::new(
                    server.name.as_deref().unwrap_or_default(),
                )?);
            }
        }
        if !configs
            .iter()
            .any(|config| matches!(config, Config::ClashApi(api) if api.management_api))
        {
            return Err("tagged_managed_access_needs_management_listener at /management".into());
        }
        if tags.is_empty() || tags.len() > 64 {
            return Err("invalid_managed_inbound_count at /inbounds".into());
        }
        Ok(tags)
    }

    pub(super) fn edit(&mut self, edits: Vec<super::runtime_edit::Edit>) -> std::io::Result<()> {
        // An expanded pointer may refer to a field generated by a preset. Never
        // flatten the template or guess which preset argument to overwrite.
        if let Some(raw) = self.original.as_mut()
            && super::runtime_edit::Edit::apply_all(std::sync::Arc::make_mut(raw), edits.clone())
                .is_err()
        {
            self.original = None;
        }
        super::runtime_edit::Edit::apply_all(&mut self.document, edits)?;
        presets::validate_expanded_document(&self.document).map_err(|_| {
            super::invalid_document("edited configuration exceeds document limits".into())
        })
    }
}

fn anchor_literal_paths(source: &mut Value, origins: &presets::Origins) -> Result<(), String> {
    let names = source
        .get("certificates")
        .and_then(Value::as_object)
        .map(|objects| objects.keys().cloned().collect())
        .unwrap_or_default();
    let mut anchors = LiteralAnchors {
        origins,
        names,
        prefixes: BTreeMap::new(),
    };
    anchors.visit(source, "", &mut Vec::new(), false)
}

struct LiteralAnchors<'a> {
    origins: &'a presets::Origins,
    names: BTreeSet<String>,
    prefixes: BTreeMap<PathBuf, PathBuf>,
}

impl LiteralAnchors<'_> {
    fn visit(
        &mut self,
        value: &mut Value,
        path: &str,
        keys: &mut Vec<String>,
        source_group: bool,
    ) -> Result<(), String> {
        match value {
            Value::Object(fields) => {
                let source_group = source_group
                    || (keys.len() == 2
                        && keys[0] == "rule_sets"
                        && fields.get("type").and_then(Value::as_str) == Some("sources"));
                for (key, value) in fields {
                    self.child(key, value, path, keys, source_group)?;
                }
            }
            Value::Array(values) => {
                for (index, value) in values.iter_mut().enumerate() {
                    self.child(&index.to_string(), value, path, keys, source_group)?;
                }
            }
            Value::String(value) => self.anchor(value, path, keys, source_group)?,
            _ => {}
        }
        Ok(())
    }

    fn child(
        &mut self,
        key: &str,
        value: &mut Value,
        parent: &str,
        keys: &mut Vec<String>,
        source_group: bool,
    ) -> Result<(), String> {
        keys.push(key.to_owned());
        let result = self.visit(value, &child(parent, key), keys, source_group);
        keys.pop();
        result
    }

    fn anchor(
        &mut self,
        value: &mut String,
        path: &str,
        keys: &[String],
        source_group: bool,
    ) -> Result<(), String> {
        let Some(file) = self.origins.get(path) else {
            return Ok(());
        };
        if value.is_empty() || !Path::new(value.as_str()).is_relative() {
            return Ok(());
        }
        let pem = pem_field(keys)
            && !self.names.contains(value.as_str())
            && super::is_pem_file_path(value);
        if !pem && !explicit_path(keys, source_group) {
            return Ok(());
        }
        if !self.prefixes.contains_key(file) {
            let absolute =
                std::path::absolute(file).map_err(|_| format!("invalid_config_path at {path}"))?;
            let parent = absolute
                .parent()
                .ok_or_else(|| format!("invalid_config_path at {path}"))?;
            self.prefixes.insert(file.clone(), parent.to_owned());
        }
        let anchored = self.prefixes[file].join(value.as_str());
        *value = anchored
            .to_str()
            .ok_or_else(|| format!("invalid_config_path at {path}"))?
            .to_owned();
        Ok(())
    }
}

fn explicit_path(keys: &[String], source_group: bool) -> bool {
    match keys {
        [scope, path] if scope == "management" && path == "cache_file_path" => true,
        [scope, path] if scope == "settings" && path == "rule_cache_dir" => true,
        [scope, _, path] if scope == "inbounds" && path == "path" => true,
        [scope, section, _, path]
            if scope == "management" && section == "listeners" && path == "path" =>
        {
            true
        }
        [scope, _, key] if scope == "certificates" => matches!(
            key.as_str(),
            "path" | "cert" | "key" | "state_dir" | "ca_cert"
        ),
        [scope, _, key] | [scope, _, key, _]
            if scope == "rule_sets" && source_group && key == "rules" =>
        {
            true
        }
        _ => rule_source_path(keys),
    }
}

fn rule_source_path(keys: &[String]) -> bool {
    let Some((field, parent)) = keys.split_last() else {
        return false;
    };
    if field != "path" {
        return false;
    }
    parent
        .iter()
        .rev()
        .find(|key| {
            !matches!(key.as_str(), "all" | "any" | "not")
                && !key.bytes().all(|byte| byte.is_ascii_digit())
        })
        .is_some_and(|key| {
            matches!(
                key.as_str(),
                "match"
                    | "conditions"
                    | "masks"
                    | "rule"
                    | "rules"
                    | "override_rules"
                    | "packet_rules"
            )
        })
}

fn pem_field(keys: &[String]) -> bool {
    let mut keys = keys.iter().rev();
    let Some(field) = keys.next() else {
        return false;
    };
    matches!(field.as_str(), "cert" | "key" | "client_ca_certs")
        || (field.bytes().all(|byte| byte.is_ascii_digit())
            && keys.next().is_some_and(|field| field == "client_ca_certs"))
}

fn merge(
    target: &mut Map<String, Value>,
    incoming: Map<String, Value>,
    parent: &str,
    file: Option<&Path>,
    origins: &mut BTreeMap<String, PathBuf>,
) -> Result<(), String> {
    for (name, value) in incoming {
        let path = child(parent, &name);
        if NAMED_SECTIONS.contains(&path.as_str())
            && matches!(&value, Value::Object(fields) if !is_preset_expression(fields))
        {
            let Value::Object(section) = value else {
                unreachable!()
            };
            let existing = target
                .entry(name)
                .or_insert_with(|| Value::Object(Map::new()));
            let Some(existing) = existing.as_object_mut() else {
                return Err(format!("duplicate_config_definition at {path}"));
            };
            if is_preset_expression(existing) {
                return Err(format!("duplicate_config_definition at {path}"));
            }
            merge(existing, section, &path, file, origins)?;
            continue;
        }
        if target.insert(name, value).is_some() {
            return Err(format!("duplicate_config_definition at {path}"));
        }
        if let Some(file) = file {
            origins.insert(path, file.to_owned());
        }
    }
    Ok(())
}

fn is_preset_expression(fields: &Map<String, Value>) -> bool {
    ["$param", "$use", "$select"]
        .iter()
        .any(|key| fields.contains_key(*key))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u64,
    #[serde(default)]
    managed_access: ManagedAccessMode,
    #[serde(default)]
    inbounds: BTreeMap<String, Value>,
    #[serde(default)]
    outbounds: BTreeMap<String, Value>,
    #[serde(default)]
    routing: BTreeMap<String, Value>,
    #[serde(default)]
    chains: BTreeMap<String, Value>,
    #[serde(default)]
    groups: BTreeMap<String, Value>,
    #[serde(default)]
    probes: BTreeMap<String, Value>,
    #[serde(default)]
    rule_sets: BTreeMap<String, Value>,
    #[serde(default)]
    certificates: BTreeMap<String, Value>,
    settings: Option<Value>,
    #[serde(default)]
    dns: Dns,
    #[serde(default)]
    management: Management,
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ManagedAccessMode {
    #[default]
    LegacyGlobal,
    Tagged,
}

/// Only a name from a strictly validated configured server may key a managed scope.
#[derive(Clone, Debug)]
pub(crate) struct ValidatedInboundTag(String);

fn scoped_managed_vless(protocol: &super::ServerProxyConfig) -> Result<bool, String> {
    use super::ServerProxyConfig as P;
    match protocol {
        P::Vless { managed_users, .. } => Ok(*managed_users),
        P::Trojan { managed_users, .. }
        | P::Vmess { managed_users, .. }
        | P::Anytls { managed_users, .. }
        | P::Hysteria2 { managed_users, .. }
        | P::TuicV5 { managed_users, .. }
        | P::Naiveproxy { managed_users, .. } => {
            if *managed_users {
                Err("unsupported_tagged_managed_protocol at /inbounds".into())
            } else {
                Ok(false)
            }
        }
        P::Tls {
            tls_targets,
            default_tls_target,
            shadowtls_targets,
            reality_targets,
            ..
        } => scoped_managed_children(
            tls_targets
                .values()
                .map(|target| &target.protocol)
                .chain(default_tls_target.iter().map(|target| &target.protocol))
                .chain(shadowtls_targets.values().map(|target| &target.protocol))
                .chain(reality_targets.values().map(|target| &target.protocol)),
        ),
        P::Websocket { targets } => {
            scoped_managed_children(targets.iter().map(|target| &target.protocol))
        }
        P::SudokuMask(config) => scoped_managed_vless(&config.protocol),
        P::Xhttp(config) => scoped_managed_vless(&config.protocol),
        P::Wireguard(_)
        | P::Http { .. }
        | P::Socks { .. }
        | P::Shadowsocks { .. }
        | P::Snell { .. }
        | P::PortForward { .. }
        | P::Mixed { .. } => Ok(false),
    }
}

fn scoped_managed_children<'a>(
    mut children: impl Iterator<Item = &'a super::ServerProxyConfig>,
) -> Result<bool, String> {
    // All branches must be checked, even after finding one managed VLESS leaf.
    children.try_fold(false, |found, child| {
        Ok(scoped_managed_vless(child)? || found)
    })
}

impl ValidatedInboundTag {
    fn new(name: &str) -> Result<Self, String> {
        if !(1..=64).contains(&name.len())
            || !name.as_bytes()[0].is_ascii_alphanumeric()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err("invalid_managed_inbound_tag at /inbounds".into());
        }
        Ok(Self(name.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Dns {
    default: Option<Value>,
    bootstrap: Option<std::net::SocketAddr>,
    #[serde(default)]
    groups: BTreeMap<String, Value>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Management {
    #[serde(default)]
    listeners: BTreeMap<String, Value>,
    cache_file_path: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Inbound {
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
struct Chain {
    chain: super::ClientChain,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    url: String,
    #[serde(default = "probe_interval")]
    interval: u64,
    #[serde(default = "probe_timeout")]
    timeout: u64,
    #[serde(default = "probe_tolerance")]
    tolerance: u16,
    #[serde(default = "probe_lazy")]
    lazy: bool,
}

fn probe_interval() -> u64 {
    300
}
fn probe_timeout() -> u64 {
    5000
}
fn probe_tolerance() -> u16 {
    50
}
fn probe_lazy() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    #[serde(default)]
    rules: Vec<Value>,
    default: Action,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum RuleSet {
    Rules { rules: Vec<Value> },
    Sources { rules: Value },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    #[serde(rename = "match")]
    predicate: Value,
    action: Action,
    no_resolve: Option<bool>,
    anti_dpi: Option<Value>,
    require_anti_dpi: Option<bool>,
    anti_dpi_auto: Option<Value>,
}

#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Route {
        target: String,
        override_address: Option<String>,
    },
    Reject,
}

struct Lowerer<'a> {
    origins: &'a BTreeMap<String, PathBuf>,
    configs: Vec<(Config, Option<&'a Path>)>,
}

impl<'a> Lowerer<'a> {
    fn new(origins: &'a BTreeMap<String, PathBuf>) -> Self {
        Self {
            origins,
            configs: Vec::new(),
        }
    }

    fn emit(&mut self, config: Config, path: &str) {
        let origin = self.origin(path);
        self.configs.push((config, origin));
    }

    fn origin(&self, path: &str) -> Option<&'a Path> {
        presets::origin_at(self.origins, path)
    }

    fn lower(mut self, document: Document) -> Result<Vec<Config>, String> {
        debug_assert_eq!(document.version, 1);
        let mut routes = names(&[&document.outbounds, &document.chains, &document.groups])?;
        routes.insert("direct".into());
        let mut policies = document.routing.keys().cloned().collect::<BTreeSet<_>>();
        names(&[&document.routing, &document.rule_sets])?;
        policies.extend(
            document
                .rule_sets
                .iter()
                .filter(|(_, value)| value.get("type").and_then(Value::as_str) == Some("rules"))
                .map(|(name, _)| name.clone()),
        );
        let probes = parse_probes(document.probes)?;
        self.lower_targets(
            document.outbounds,
            document.chains,
            document.groups,
            &probes,
        )?;
        self.lower_routing(document.routing, document.rule_sets, &routes)?;
        self.lower_inbounds(document.inbounds, &policies)?;
        self.lower_certificates(document.certificates)?;
        self.lower_settings(document.settings, document.dns)?;
        self.lower_management(document.management)?;
        self.anchor()
    }

    fn lower_targets(
        &mut self,
        outbounds: BTreeMap<String, Value>,
        chains: BTreeMap<String, Value>,
        groups: BTreeMap<String, Value>,
        probes: &BTreeMap<String, Probe>,
    ) -> Result<(), String> {
        for (name, value) in outbounds {
            let path = child("/outbounds", &name);
            if name == "direct" && value == json!({"protocol": {"type": "direct"}}) {
                continue;
            }
            self.emit(lower_outbound(name, value, &path)?, &path);
        }
        for (name, value) in chains {
            let path = child("/chains", &name);
            let Chain { chain } = decode(value, &path)?;
            self.emit(
                single_chain(name, super::ClientGroupMember::Chain { name: None, chain }),
                &path,
            );
        }
        for (name, value) in groups {
            let path = child("/groups", &name);
            let mut fields = object(value, &path)?;
            apply_probe(&mut fields, probes, &path)?;
            insert_field(&mut fields, "client_group", Value::String(name), &path)?;
            self.emit(
                Config::ClientConfigGroup(decode(Value::Object(fields), &path)?),
                &path,
            );
        }
        Ok(())
    }

    fn lower_routing(
        &mut self,
        routing: BTreeMap<String, Value>,
        sets: BTreeMap<String, Value>,
        targets: &BTreeSet<String>,
    ) -> Result<(), String> {
        let mut definitions = BTreeMap::new();
        for (name, value) in routing {
            let path = child("/routing", &name);
            reject_builtin_policy(&name, &path)?;
            let policy: Policy = decode(value, &path)?;
            definitions.insert(
                name,
                PolicyEntry {
                    path,
                    rules: policy.rules,
                    default: Some(policy.default),
                },
            );
        }
        for (name, value) in sets {
            let path = child("/rule_sets", &name);
            reject_builtin_policy(&name, &path)?;
            match decode(value, &path)? {
                RuleSet::Rules { rules } => {
                    definitions.insert(
                        name,
                        PolicyEntry {
                            path,
                            rules,
                            default: None,
                        },
                    );
                }
                RuleSet::Sources { rules } => self.emit(
                    Config::RuleSourceGroup(decode(
                        json!({"rule_source_group": name, "rules": rules}),
                        &path,
                    )?),
                    &path,
                ),
            }
        }
        let mut compiler = PolicyCompiler {
            definitions: &definitions,
            targets,
            origins: self,
            active: BTreeSet::new(),
            remaining_nodes: 200_000,
            remaining_bytes: 32 * 1024 * 1024,
        };
        let configs = definitions
            .iter()
            .map(|(name, entry)| {
                let mut rules = Vec::new();
                compiler.expand(name, &entry.path, &mut rules)?;
                if rules.is_empty() {
                    return Err(format!("invalid_routing_policy at {}", entry.path));
                }
                Ok(Config::RuleConfigGroup(
                    super::types::groups::RuleConfigGroup {
                        rule_group: name.clone(),
                        rules: crate::option_util::OneOrSome::Some(rules),
                    },
                ))
            })
            .collect::<Result<Vec<_>, String>>()?;
        for config in configs {
            self.emit(config, "");
        }
        Ok(())
    }

    fn lower_inbounds(
        &mut self,
        inbounds: BTreeMap<String, Value>,
        policies: &BTreeSet<String>,
    ) -> Result<(), String> {
        for (name, value) in inbounds {
            let path = child("/inbounds", &name);
            let inbound: Inbound = decode(value, &path)?;
            self.emit(inbound.lower(name, policies, &path)?, &path);
        }
        Ok(())
    }

    fn lower_certificates(&mut self, entries: BTreeMap<String, Value>) -> Result<(), String> {
        for (name, value) in entries {
            let path = child("/certificates", &name);
            let mut fields = object(value, &path)?;
            let record = if fields.get("type").and_then(Value::as_str) == Some("pem") {
                fields.remove("type");
                insert_field(&mut fields, "pem", Value::String(name), &path)?;
                Config::NamedPem(decode(Value::Object(fields), &path)?)
            } else {
                insert_field(
                    &mut fields,
                    "certificate_source",
                    Value::String(name),
                    &path,
                )?;
                Config::CertificateSource(decode(Value::Object(fields), &path)?)
            };
            self.emit(record, &path);
        }
        Ok(())
    }

    fn lower_settings(&mut self, settings: Option<Value>, dns: Dns) -> Result<(), String> {
        for (name, value) in dns.groups {
            let path = child("/dns/groups", &name);
            let mut fields = object(value, &path)?;
            reject_fields(&fields, &["dns_servers", "dns_server"], &path)?;
            rename_field(&mut fields, "servers", "dns_servers", &path)?;
            insert_field(&mut fields, "dns_group", Value::String(name), &path)?;
            self.emit(
                Config::DnsConfigGroup(decode(Value::Object(fields), &path)?),
                &path,
            );
        }
        if settings.is_none() && dns.default.is_none() && dns.bootstrap.is_none() {
            return Ok(());
        }
        let fields = object(settings.unwrap_or_else(|| json!({})), "/settings")?;
        for key in ["default_dns", "wireguard_bootstrap_dns"] {
            if fields.contains_key(key) {
                return Err(format!("invalid_config_field at /settings/{key}"));
            }
        }
        let mut settings: super::GlobalSettings = decode(Value::Object(fields), "/settings")?;
        if let Some(default) = dns.default {
            let path = "/dns/default";
            let mut record = Config::GlobalSettings(super::GlobalSettings {
                default_dns: Some(decode(default, path)?),
                ..Default::default()
            });
            if let Some(file) = self.origin(path) {
                super::pem::anchor(&mut record, file, &self.pem_names())
                    .map_err(|_| format!("invalid_config_path at {path}"))?;
            }
            if let Config::GlobalSettings(dns) = record {
                settings.default_dns = dns.default_dns;
            }
        }
        settings.wireguard_bootstrap_dns = dns.bootstrap;
        self.emit(Config::GlobalSettings(settings), "/settings");
        Ok(())
    }

    fn lower_management(&mut self, management: Management) -> Result<(), String> {
        for (name, value) in management.listeners {
            let path = child("/management/listeners", &name);
            let mut fields = object(value, &path)?;
            reject_fields(&fields, &["clash_api_address", "clash_api_path"], &path)?;
            rename_field(&mut fields, "listen", "clash_api_address", &path)?;
            rename_field(&mut fields, "path", "clash_api_path", &path)?;
            self.emit(
                Config::ClashApi(decode(Value::Object(fields), &path)?),
                &path,
            );
        }
        if let Some(path) = management.cache_file_path {
            let location = "/management/cache_file_path";
            self.emit(
                Config::CacheFile(decode(json!({"cache_file_path": path}), location)?),
                location,
            );
        }
        Ok(())
    }

    fn pem_names(&self) -> BTreeSet<String> {
        self.configs
            .iter()
            .filter_map(|(config, _)| match config {
                Config::NamedPem(pem) => Some(pem.pem.clone()),
                Config::CertificateSource(source) => Some(source.certificate_source.clone()),
                _ => None,
            })
            .collect()
    }

    fn anchor(self) -> Result<Vec<Config>, String> {
        let pem_names = self.pem_names();
        self.configs
            .into_iter()
            .map(|(mut config, origin)| {
                if let Some(file) = origin {
                    crate::rule_set::anchor(std::slice::from_mut(&mut config), file)
                        .map_err(|_| "invalid_rule_source_path at #".to_owned())?;
                    super::pem::anchor(&mut config, file, &pem_names)
                        .map_err(|_| "invalid_config_path at #".to_owned())?;
                }
                Ok(config)
            })
            .collect()
    }
}

fn names(sections: &[&BTreeMap<String, Value>]) -> Result<BTreeSet<String>, String> {
    let mut names = BTreeSet::new();
    for entry in sections.iter().flat_map(|section| section.keys()) {
        if entry.is_empty() || !names.insert(entry.clone()) {
            return Err(format!(
                "invalid_or_duplicate_config_name at {}",
                child("", entry)
            ));
        }
    }
    Ok(names)
}

fn parse_probes(entries: BTreeMap<String, Value>) -> Result<BTreeMap<String, Probe>, String> {
    entries
        .into_iter()
        .map(|(name, value)| {
            let path = child("/probes", &name);
            let probe: Probe = decode(value, &path)?;
            super::UrlTestConfig {
                url: probe.url.clone(),
                interval: probe.interval,
                timeout: probe.timeout,
                tolerance: probe.tolerance,
                lazy: probe.lazy,
            }
            .validate()
            .map_err(|_| format!("invalid_probe at {path}"))?;
            Ok((name, probe))
        })
        .collect()
}

fn apply_probe(
    fields: &mut Map<String, Value>,
    probes: &BTreeMap<String, Probe>,
    path: &str,
) -> Result<(), String> {
    let Some(value) = fields.remove("probe") else {
        return Ok(());
    };
    let probe_path = child(path, "probe");
    let probe = value
        .as_str()
        .and_then(|name| probes.get(name))
        .ok_or_else(|| format!("unknown_probe at {probe_path}"))?;
    if fields.get("type").and_then(Value::as_str) != Some("url-test") {
        return Err(format!("unexpected_probe at {probe_path}"));
    }
    for (key, value) in [
        ("url", json!(probe.url)),
        ("interval", json!(probe.interval)),
        ("timeout", json!(probe.timeout)),
        ("tolerance", json!(probe.tolerance)),
        ("lazy", json!(probe.lazy)),
    ] {
        insert_field(fields, key, value, path)?;
    }
    Ok(())
}

fn lower_outbound(name: String, value: Value, path: &str) -> Result<Config, String> {
    let mut fields = object(value, path)?;
    if fields.contains_key("address") || fields.contains_key("name") {
        return Err(format!("invalid_outbound at {path}"));
    }
    let kind = fields
        .get("protocol")
        .and_then(|value| value.get("type"))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("expected_protocol_type at {path}/protocol/type"))?;
    match (kind, fields.contains_key("server")) {
        ("direct", true) => return Err(format!("unexpected_server at {path}/server")),
        ("direct", false) => {}
        (_, false) => return Err(format!("missing_server at {path}/server")),
        (_, true) => {}
    }
    let options = take_fields(&mut fields, DIRECT_OPTIONS);
    rename_field(&mut fields, "server", "address", path)?;
    let value = Value::Object(fields);
    let outbound: super::ClientConfig = decode(value.clone(), path)?;
    if options.is_empty() {
        // The group owns the public name. The catalog allocates its leaf separately.
        let client = super::ConfigSelection::Config(outbound);
        return Ok(single_chain(name, super::ClientGroupMember::Client(client)));
    }
    let mut options = options;
    options.insert("client_chain".into(), value);
    options.insert("client_group".into(), name.into());
    decode(Value::Object(options), path).map(Config::DirectOutbound)
}

fn single_chain(name: String, member: super::ClientGroupMember) -> Config {
    Config::ClientConfigGroup(super::ClientConfigGroup {
        client_group: name,
        group_type: super::GroupType::RoundRobin,
        default: None,
        client_chains: crate::option_util::OneOrSome::One(member),
    })
}

struct PolicyEntry {
    path: String,
    rules: Vec<Value>,
    default: Option<Action>,
}

struct PolicyCompiler<'a> {
    definitions: &'a BTreeMap<String, PolicyEntry>,
    targets: &'a BTreeSet<String>,
    origins: &'a Lowerer<'a>,
    active: BTreeSet<String>,
    remaining_nodes: usize,
    remaining_bytes: usize,
}

impl PolicyCompiler<'_> {
    fn expand(
        &mut self,
        name: &str,
        path: &str,
        output: &mut Vec<super::RuleConfig>,
    ) -> Result<(), String> {
        self.charge(0, path)?;
        if name == "allow-all-direct" {
            output.push(super::RuleConfig::default());
            return Ok(());
        }
        if name == "block-all" {
            output.push(super::RuleConfig {
                action: super::RuleActionConfig::Block,
                ..Default::default()
            });
            return Ok(());
        }
        if self.active.len() == 64 || !self.active.insert(name.to_owned()) {
            return Err(format!("routing_cycle_or_depth_limit at {path}"));
        }
        let definitions = self.definitions;
        let entry = definitions
            .get(name)
            .ok_or_else(|| format!("unknown_routing_policy at {path}"))?;
        self.expand_entry(entry, output)?;
        self.active.remove(name);
        Ok(())
    }

    fn expand_entry(
        &mut self,
        entry: &PolicyEntry,
        output: &mut Vec<super::RuleConfig>,
    ) -> Result<(), String> {
        for (index, rule) in entry.rules.iter().enumerate() {
            let path = format!("{}/rules/{index}", entry.path);
            if let Some(name) = rule.as_str() {
                self.expand(name, &path, output)?;
                continue;
            }
            self.charge(rule.to_string().len(), &path)?;
            let rule: Rule = decode(rule.clone(), &path)?;
            let record = rule.lower(self.targets, &path)?;
            output.push(self.decode_rule(record, &path)?);
        }
        if let Some(default) = &entry.default {
            let path = child(&entry.path, "default");
            let rule =
                default
                    .clone()
                    .lower(json!({"any_destination": true}), self.targets, &path)?;
            self.charge(Value::Object(rule.clone()).to_string().len(), &path)?;
            output.push(self.decode_rule(Value::Object(rule), &path)?);
        }
        Ok(())
    }

    fn charge(&mut self, bytes: usize, path: &str) -> Result<(), String> {
        self.remaining_nodes = self
            .remaining_nodes
            .checked_sub(1)
            .ok_or_else(|| format!("routing_expansion_limit at {path}"))?;
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(bytes)
            .ok_or_else(|| format!("routing_expansion_limit at {path}"))?;
        Ok(())
    }

    fn decode_rule(&self, record: Value, path: &str) -> Result<super::RuleConfig, String> {
        let mut rule: super::RuleConfig = decode(record, path)?;
        if let Some(file) = self.origins.origin(path) {
            let absolute = std::path::absolute(file)
                .map_err(|_| format!("invalid_rule_source_path at {path}"))?;
            let base = absolute
                .parent()
                .ok_or_else(|| format!("invalid_rule_source_path at {path}"))?;
            crate::rule_set::anchor_expression(&mut rule.criteria.expression, base)
                .map_err(|_| format!("invalid_rule_source_path at {path}"))?;
        }
        Ok(rule)
    }
}

fn reject_builtin_policy(name: &str, path: &str) -> Result<(), String> {
    if matches!(name, "allow-all-direct" | "block-all") {
        return Err(format!("reserved_routing_policy at {path}"));
    }
    Ok(())
}

fn validate_policy(policy: &str, policies: &BTreeSet<String>, path: &str) -> Result<(), String> {
    if policies.contains(policy) || matches!(policy, "allow-all-direct" | "block-all") {
        Ok(())
    } else {
        Err(format!("unknown_routing_policy at {path}"))
    }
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
            return self.lower_tun(name, routing, tun, policies, path);
        }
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
        let record = self.record(name, routing, path)?;
        decode(Value::Object(record), path).map(Config::Server)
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
        name: String,
        routing: String,
        mut tun: Map<String, Value>,
        policies: &BTreeSet<String>,
        path: &str,
    ) -> Result<Config, String> {
        if self.listen.is_some()
            || self.path.is_some()
            || self.protocol.is_some()
            || self.transport.is_some()
            || self.tcp_settings.is_some()
            || self.quic_settings.is_some()
        {
            return Err(format!("unexpected_tun_listener_option at {path}"));
        }
        let tun_path = child(path, "tun");
        if tun.contains_key("packet_rules") || tun.contains_key("rule") {
            return Err(format!("invalid_config_field at {tun_path}"));
        }
        if let Some(packet) = tun.remove("packet_routing") {
            let packet_path = child(&tun_path, "packet_routing");
            let policy = packet
                .as_str()
                .ok_or_else(|| format!("invalid_routing_policy at {packet_path}"))?;
            validate_policy(policy, policies, &packet_path)?;
            tun.insert("packet_rules".into(), packet);
        }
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
}

impl Rule {
    fn lower(self, targets: &BTreeSet<String>, path: &str) -> Result<Value, String> {
        let mut result = self
            .action
            .lower(self.predicate, targets, &child(path, "action"))?;
        optional_field(&mut result, "no_resolve", self.no_resolve.map(Value::Bool));
        optional_field(
            &mut result,
            "require_anti_dpi",
            self.require_anti_dpi.map(Value::Bool),
        );
        optional_field(&mut result, "anti_dpi", self.anti_dpi);
        optional_field(&mut result, "anti_dpi_auto", self.anti_dpi_auto);
        Ok(Value::Object(result))
    }
}

impl Action {
    fn lower(
        self,
        predicate: Value,
        targets: &BTreeSet<String>,
        path: &str,
    ) -> Result<Map<String, Value>, String> {
        let mut fields = Map::from_iter([("conditions".into(), predicate)]);
        match self {
            Self::Route {
                target,
                override_address,
            } => {
                if !targets.contains(&target) {
                    return Err(format!("unknown_outbound at {path}/target"));
                }
                fields.insert("action".into(), "allow".into());
                fields.insert("client_chain".into(), target.into());
                optional_field(
                    &mut fields,
                    "override_address",
                    override_address.map(Value::String),
                );
            }
            Self::Reject => {
                fields.insert("action".into(), "block".into());
            }
        }
        Ok(fields)
    }
}

fn decode<T: DeserializeOwned>(value: Value, path: &str) -> Result<T, String> {
    serde_json::from_value(value).map_err(|_| format!("invalid_config_field at {path}"))
}

fn object(value: Value, path: &str) -> Result<Map<String, Value>, String> {
    match value {
        Value::Object(fields) => Ok(fields),
        _ => Err(format!("expected_config_object at {path}")),
    }
}

fn reject_fields(fields: &Map<String, Value>, reserved: &[&str], path: &str) -> Result<(), String> {
    if let Some(key) = reserved.iter().find(|key| fields.contains_key(**key)) {
        return Err(format!("invalid_config_field at {}", child(path, key)));
    }
    Ok(())
}

fn insert_field(
    fields: &mut Map<String, Value>,
    key: &str,
    value: Value,
    path: &str,
) -> Result<(), String> {
    if fields.insert(key.into(), value).is_some() {
        return Err(format!("invalid_config_field at {}", child(path, key)));
    }
    Ok(())
}

fn optional_field(fields: &mut Map<String, Value>, key: &str, value: Option<Value>) {
    if let Some(value) = value {
        fields.insert(key.into(), value);
    }
}

fn rename_field(
    fields: &mut Map<String, Value>,
    from: &str,
    to: &str,
    path: &str,
) -> Result<(), String> {
    if let Some(value) = fields.remove(from) {
        insert_field(fields, to, value, path)?;
    }
    Ok(())
}

fn take_fields(fields: &mut Map<String, Value>, keys: &[&str]) -> Map<String, Value> {
    keys.iter()
        .filter_map(|key| fields.remove(*key).map(|value| ((*key).into(), value)))
        .collect()
}

#[cfg(test)]
fn parse(input: &str) -> Result<Vec<Config>, String> {
    let mut batch = Batch::default();
    batch.add(input, None)?;
    batch.compile()
}

#[cfg(test)]
mod tests {
    use super::{Batch, ValidatedInboundTag};
    use serde_json::{Value, json};

    #[test]
    fn canonical_document_lowers_expanded_outbound_and_explicit_default() {
        let document = json!({
            "version": 1,
            "inbounds": {
                "local": {"listen": "127.0.0.1:1080", "protocol": {"type": "mixed"}, "routing": "main"}
            },
            "outbounds": {
                "proxy": {
                    "server": "127.0.0.1:1081",
                    "protocol": {"$use": "socks", "args": {"username": "fixture"}}
                }
            },
            "routing": {
                "main": {
                    "rules": [{"match": {"domain_suffix": ["example.org"]}, "action": {"type": "route", "target": "proxy"}}],
                    "default": {"type": "reject"}
                }
            },
            "presets": {
                "socks": {
                    "params": {"username": {"type": "string"}},
                    "body": {"type": "socks", "username": {"$param": "username"}, "password": "fixture"}
                }
            }
        });
        let result = crate::config::load_config_str(&document.to_string()).unwrap();
        let serialized = serde_json::to_value(&result).unwrap();
        let actual = serialized.as_array().unwrap();
        assert!(actual.iter().any(|entry| entry["name"] == "local"));
        assert!(actual.iter().any(|entry| {
            entry["rule_group"] == "main" && entry["rules"][1]["action"] == "block"
        }));
        assert!(actual.iter().any(|entry| {
            entry["client_group"] == "proxy"
                && entry.to_string().contains(r#""username":"fixture""#)
        }));
    }

    fn compile_managed_inbound(
        mode: Option<&str>,
        tag: &str,
        protocol: Value,
    ) -> Result<Option<Vec<ValidatedInboundTag>>, String> {
        let admin_path = if cfg!(windows) {
            r"\\.\pipe\blazecore-0123456789abcdef0123456789abcdef"
        } else {
            "/tmp/test-admin.sock"
        };
        let mut document = json!({
            "version": 1,
            "inbounds": {
                (tag): {"listen":"127.0.0.1:8080","routing":"main","protocol":protocol},
                "static-proxy": {"listen":"127.0.0.1:8081","routing":"main","protocol":{"type":"mixed"}},
            },
            "routing":{"main":{"default":{"type":"route","target":"direct"}}},
            "management":{"listeners":{"admin":{"path":admin_path,"secret":"x".repeat(32),"management_api":true}}},
        });
        if let Some(mode) = mode {
            document["managed_access"] = json!(mode);
        }
        let mut batch = Batch::default();
        batch.add(&document.to_string(), None)?;
        let source = batch.resolve()?;
        let configs = source.compile()?;
        source.managed_access_tags(&configs)
    }

    #[test]
    fn managed_inbound_tagging_requires_explicit_native_mode_and_exact_valid_name() {
        let protocol = json!({"type":"vless","managed_users":true});
        assert!(
            compile_managed_inbound(None, "name", protocol.clone())
                .unwrap()
                .is_none()
        );
        let tags = compile_managed_inbound(Some("tagged"), "Exact.tag-A", protocol.clone())
            .unwrap()
            .unwrap();
        assert_eq!(
            tags.iter()
                .map(ValidatedInboundTag::as_str)
                .collect::<Vec<_>>(),
            ["Exact.tag-A"]
        );
        assert!(compile_managed_inbound(Some("typo"), "name", protocol.clone()).is_err());
        assert!(compile_managed_inbound(Some("tagged"), "invalid/name", protocol).is_err());
    }

    #[test]
    fn tagged_mode_rejects_managed_non_vless_instead_of_falling_back() {
        let trojan = json!({"type":"trojan","managed_users":true});
        assert!(
            compile_managed_inbound(None, "legacy", trojan.clone())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            compile_managed_inbound(Some("tagged"), "legacy", trojan).unwrap_err(),
            "unsupported_tagged_managed_protocol at /inbounds"
        );
    }

    #[test]
    fn merged_presets_keep_definition_and_argument_file_origins() {
        let temp = tempfile::tempdir().unwrap();
        let receiver = temp.path().join("receiver/config.json");
        let presets = temp.path().join("library/presets.json");
        let mut batch = super::Batch::default();
        batch
            .add(
                r#"{
            "version":1,
            "certificates":{
                "preset":{"type":"pem","path":{"$use":"stored"}},
                "caller":{"type":"pem","path":{"$use":"copy","args":{"path":"supplied.pem"}}}
            }
        }"#,
                Some(&receiver),
            )
            .unwrap();
        batch.add(r#"{
            "version":1,
            "presets":{
                "stored":{"body":"stored.pem"},
                "copy":{"params":{"path":{"type":"string"}},"body":{"$use":"pass","args":{"source":{"$param":"path"}}}},
                "pass":{"params":{"source":{"type":"string"}},"body":{"$param":"source"}}
            }
        }"#, Some(&presets)).unwrap();

        let configs = batch.compile().unwrap();
        let paths = configs
            .iter()
            .map(|config| {
                let super::Config::NamedPem(pem) = config else {
                    panic!("expected named PEM");
                };
                let crate::config::PemSource::Path(path) = &pem.source else {
                    panic!("expected PEM path");
                };
                (pem.pem.as_str(), std::path::Path::new(path))
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(paths["caller"], temp.path().join("receiver/supplied.pem"));
        assert_eq!(paths["preset"], temp.path().join("library/stored.pem"));
    }

    #[test]
    fn unresolved_policy_in_unused_inbound_or_outbound_is_rejected() {
        let result = super::parse(
            r#"{
            "version": 1,
            "routing": {"main": {"default": {"type": "route", "target": "missing"}}}
        }"#,
        );
        assert!(result.unwrap_err().contains("/routing/main/default/target"));
    }
}
