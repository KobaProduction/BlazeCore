//! Managed listener names and validation of tagged server protocols.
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
pub(crate) struct ValidatedInboundTag(String, &'static str);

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
                && let Some(protocol) = scoped_managed_protocol(&server.protocol)?
            {
                tags.push(ValidatedInboundTag::new(
                    server.name.as_deref().unwrap_or_default(),
                    protocol,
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

fn scoped_managed_protocol(protocol: &Protocol) -> Result<Option<&'static str>, String> {
    use Protocol::*;
    match protocol {
        Vless { managed_users, .. } => Ok(managed_users.then_some("vless")),
        Socks { auth, .. } => Ok(auth.managed().then_some("socks5")),
        Http { auth } => Ok(auth.managed().then_some("http")),
        Mixed { auth, .. } => Ok(auth.managed().then_some("mixed")),
        Trojan { managed_users, .. }
        | Vmess { managed_users, .. }
        | Anytls { managed_users, .. }
        | Hysteria2 { managed_users, .. }
        | TuicV5 { managed_users, .. }
        | Naiveproxy { managed_users, .. } => unsupported_managed(*managed_users),
        Tls { .. } | Websocket { .. } | SudokuMask(_) | Xhttp(_) => scoped_transport(protocol),
        Wireguard(_) | HttpRouter(_) | Shadowsocks { .. } | Snell { .. } | PortForward { .. } => {
            Ok(None)
        }
    }
}

fn scoped_transport(protocol: &Protocol) -> Result<Option<&'static str>, String> {
    match protocol {
        Protocol::Websocket { targets } => {
            scoped_managed_children(targets.iter().map(|t| &t.protocol))
        }
        Protocol::SudokuMask(config) => scoped_managed_protocol(&config.protocol),
        Protocol::Xhttp(config) => scoped_managed_protocol(&config.protocol),
        _ => scoped_tls(protocol),
    }
}

fn unsupported_managed(managed: bool) -> Result<Option<&'static str>, String> {
    if managed {
        Err("unsupported_tagged_managed_protocol at /inbounds".into())
    } else {
        Ok(None)
    }
}

fn scoped_tls(protocol: &Protocol) -> Result<Option<&'static str>, String> {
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
) -> Result<Option<&'static str>, String> {
    // A tagged directory must never transfer grants to a different protocol.
    children.try_fold(None, |found, child| {
        let next = scoped_managed_protocol(child)?;
        if found.is_some() && next.is_some() && found != next {
            return Err("multiple_managed_protocols_at_one_tag at /inbounds".into());
        }
        Ok(found.or(next))
    })
}

impl ValidatedInboundTag {
    fn new(name: &str, protocol: &'static str) -> Result<Self, String> {
        if !(1..=64).contains(&name.len())
            || !name.as_bytes()[0].is_ascii_alphanumeric()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err("invalid_managed_inbound_tag at /inbounds".into());
        }
        Ok(Self(name.to_owned(), protocol))
    }

    pub(crate) fn binding(&self) -> (&str, &'static str) {
        (&self.0, self.1)
    }
}
