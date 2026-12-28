//! Managed VLESS listener names and validation of tagged server protocols.
use super::{Config, Source};
use crate::config::ServerProxyConfig as Protocol;

#[derive(Clone, Copy, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ManagedAccessMode {
    #[default]
    LegacyGlobal,
    Tagged,
}

/// Only a validated configured server name may key a managed scope.
#[derive(Clone, Debug)]
pub(crate) struct ValidatedInboundTag(String);

impl Source {
    pub(in crate::config) fn managed_access_tags(
        &self,
        configs: &[Config],
    ) -> Result<Option<Vec<ValidatedInboundTag>>, String> {
        if !self.has_tagged_managed_access() {
            return Ok(None);
        }
        Self::checked_managed_access_tags(configs).map(Some)
    }

    pub(in crate::config) fn has_tagged_managed_access(&self) -> bool {
        self.document["managed_access"] == "tagged"
    }

    pub(super) fn checked_managed_access_tags(
        configs: &[Config],
    ) -> Result<Vec<ValidatedInboundTag>, String> {
        require_management(configs)?;
        let mut tags = Vec::new();
        for config in configs {
            if let Config::Server(server) = config
                && scoped_managed_vless(&server.protocol)?
            {
                tags.push(ValidatedInboundTag::new(
                    server.name.as_deref().unwrap_or_default(),
                )?);
            }
        }
        if tags.is_empty() || tags.len() > 64 {
            return Err("invalid_managed_inbound_count at /inbounds".into());
        }
        Ok(tags)
    }
}

fn require_management(configs: &[Config]) -> Result<(), String> {
    if !configs
        .iter()
        .any(|config| matches!(config, Config::ClashApi(api) if api.management_api))
    {
        return Err("tagged_managed_access_needs_management_listener at /management".into());
    }
    Ok(())
}

fn scoped_managed_vless(protocol: &Protocol) -> Result<bool, String> {
    use Protocol::*;
    match protocol {
        Vless { managed_users, .. } => Ok(*managed_users),
        Trojan { managed_users, .. }
        | Vmess { managed_users, .. }
        | Anytls { managed_users, .. }
        | Hysteria2 { managed_users, .. }
        | TuicV5 { managed_users, .. }
        | Naiveproxy { managed_users, .. } => unsupported_managed(*managed_users),
        Tls { .. } | Websocket { .. } | SudokuMask(_) | Xhttp(_) => scoped_transport(protocol),
        Wireguard(_)
        | HttpRouter(_)
        | Http { .. }
        | Socks { .. }
        | Shadowsocks { .. }
        | Snell { .. }
        | PortForward { .. }
        | Mixed { .. } => Ok(false),
    }
}

fn scoped_transport(protocol: &Protocol) -> Result<bool, String> {
    match protocol {
        Protocol::Websocket { targets } => {
            scoped_managed_children(targets.iter().map(|t| &t.protocol))
        }
        Protocol::SudokuMask(config) => scoped_managed_vless(&config.protocol),
        Protocol::Xhttp(config) => scoped_managed_vless(&config.protocol),
        _ => scoped_tls(protocol),
    }
}

fn unsupported_managed(managed: bool) -> Result<bool, String> {
    if managed {
        Err("unsupported_tagged_managed_protocol at /inbounds".into())
    } else {
        Ok(false)
    }
}

fn scoped_tls(protocol: &Protocol) -> Result<bool, String> {
    let Protocol::Tls {
        tls_targets,
        default_tls_target,
        shadowtls_targets,
        reality_targets,
        ..
    } = protocol
    else {
        unreachable!()
    };
    scoped_managed_children(
        tls_targets
            .values()
            .map(|target| &target.protocol)
            .chain(default_tls_target.iter().map(|target| &target.protocol))
            .chain(shadowtls_targets.values().map(|target| &target.protocol))
            .chain(reality_targets.values().map(|target| &target.protocol)),
    )
}

fn scoped_managed_children<'a>(
    mut children: impl Iterator<Item = &'a Protocol>,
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
