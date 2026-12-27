use super::pem::NamedPems;
use std::collections::BTreeMap;
use std::io;
use std::num::{NonZeroU16, NonZeroU32};

use blazecore_domain::endpoint::{DirectIpFamily, Ipv4OptionPadding, TcpUserTimeout};

use super::anti_dpi::TCP_REJECT_BEFORE_DIAL_REQUIRES;
use super::types::rules::RuleCriteria;
use super::{
    AntiDpiProfileConfig, AntiDpiProfileRef, ClientChain, ClientChainHop, ConfigSelection,
    DirectOutboundConfig, GlobalLimits, HopPlan, ResolvedClientChain, ResolvedClientProxyConfig,
    compiler, composition::invalid,
};
use crate::option_util::{NoneOrSome, OneOrSome};

pub(crate) const DIRECT_TCP_OPTIONS_AVAILABLE: bool = cfg!(target_os = "linux");
pub(crate) const DIRECT_IP_OPTIONS_AVAILABLE: bool = cfg!(any(target_os = "linux", windows));
pub(crate) const MAX_SEGMENT_SIZE_MIN_BYTES: u16 = 88;
pub(crate) const MAX_SEGMENT_SIZE_MAX_BYTES: u16 = 32767;
pub(crate) const RECEIVE_WINDOW_CLAMP_MIN_BYTES: u16 = 4096;
pub(crate) const RECEIVE_WINDOW_CLAMP_MAX_BYTES: u16 = u16::MAX;

struct DirectCompiler<'a> {
    profiles: &'a BTreeMap<String, AntiDpiProfileConfig>,
    groups: &'a compiler::Groups,
    pems: &'a NamedPems,
    limits: GlobalLimits,
}

#[derive(Default)]
pub(super) struct Outbounds(BTreeMap<String, Outbound>);

struct Outbound {
    profile: Option<AntiDpiProfileRef>,
    chains: NoneOrSome<ResolvedClientChain>,
}

impl Outbounds {
    pub(super) fn compile(
        declarations: Vec<DirectOutboundConfig>,
        profiles: &BTreeMap<String, AntiDpiProfileConfig>,
        groups: &compiler::Groups,
        pems: &NamedPems,
        limits: GlobalLimits,
    ) -> io::Result<Self> {
        let compiler = DirectCompiler {
            profiles,
            groups,
            pems,
            limits,
        };
        let mut outbounds = Self::default();
        for declaration in declarations {
            let name = &declaration.client_group;
            outbounds.check_name(name, groups)?;
            let (name, outbound) = compiler.resolve(declaration)?;
            outbounds.0.insert(name, outbound);
        }
        Ok(outbounds)
    }

    fn check_name(&self, name: &str, groups: &compiler::Groups) -> io::Result<()> {
        if name.trim().is_empty() {
            return Err(invalid(
                "profiled Direct outbound requires a nonempty client_group",
            ));
        }
        if groups.contains_group(name) || self.0.contains_key(name) {
            return Err(invalid(format!("client group already exists: {name}")));
        }
        Ok(())
    }

    pub(super) fn bind_rule(
        &self,
        chains: &NoneOrSome<ClientChain>,
        criteria: &mut RuleCriteria,
    ) -> io::Result<Option<NoneOrSome<ResolvedClientChain>>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        if let Some(name) = single_group_reference(chains) {
            return self
                .0
                .get(name)
                .map(|outbound| outbound.bind(name, criteria))
                .transpose();
        }
        if let Some(name) = referenced_group_names(chains).find(|name| self.0.contains_key(*name)) {
            return Err(invalid(format!(
                "profiled Direct outbound {name:?} must be the sole hop in the sole route alternative"
            )));
        }
        Ok(None)
    }
}

impl Outbound {
    fn bind(
        &self,
        name: &str,
        criteria: &mut RuleCriteria,
    ) -> io::Result<NoneOrSome<ResolvedClientChain>> {
        if let Some(profile) = &self.profile {
            if criteria.anti_dpi.is_some() {
                return Err(invalid(format!(
                    "profiled Direct outbound {name:?} cannot be combined with rule-level anti_dpi"
                )));
            }
            criteria.anti_dpi = Some(Box::new(profile.clone()));
        }
        Ok(self.chains.clone())
    }
}

impl DirectCompiler<'_> {
    fn resolve(&self, mut declaration: DirectOutboundConfig) -> io::Result<(String, Outbound)> {
        let name = std::mem::take(&mut declaration.client_group);
        let outbound = self.compile_outbound(declaration).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("profiled Direct outbound {name:?}: {error}"),
            )
        })?;
        Ok((name, outbound))
    }

    fn compile_outbound(&self, mut options: DirectOutboundConfig) -> io::Result<Outbound> {
        validate_direct(&options)?;
        let protocol = socket_protocol(&options)?;
        let profile = bind_profile(&mut options, self.profiles)?;
        if profile.is_none() && protocol.is_none() {
            return Err(invalid(
                "Direct outbound requires anti_dpi or max_segment_size or receive_window_clamp or udp_dont_fragment or udp_allow_ipv4_fragmentation or udp_ipv4_option_padding_bytes or udp_hop_limit or tcp_hop_limit or tcp_user_timeout_ms or tcp_notsent_lowat_bytes or ip_family",
            ));
        }
        let chains = NoneOrSome::One(self.chain(options.client_chain, protocol)?);
        if let Some(profile) = &profile {
            profile.validate_chains(&chains)?;
        }
        Ok(Outbound { profile, chains })
    }

    fn chain(
        &self,
        client: ConfigSelection<super::ClientConfig>,
        protocol: Option<ResolvedClientProxyConfig>,
    ) -> io::Result<ResolvedClientChain> {
        let mut chain = compiler::compile_chain(
            OneOrSome::One(ClientChainHop::Single(client)),
            self.groups,
            self.pems,
            self.limits,
        )?;
        if let Some(protocol) = protocol {
            let OneOrSome::One(HopPlan::Single(client)) = &mut chain.hops else {
                return Err(invalid("Direct outbound options require one Direct hop"));
            };
            client.protocol = protocol;
        }
        Ok(chain)
    }
}

fn validate_direct(options: &DirectOutboundConfig) -> io::Result<()> {
    let direct = match &options.client_chain {
        ConfigSelection::GroupName(name) => name == "direct",
        ConfigSelection::Config(client) => client.protocol.is_direct(),
    };
    if !direct {
        return Err(invalid(
            "client_chain must be direct or one inline Direct client",
        ));
    }
    Ok(())
}

struct TcpOptions {
    max_segment_size: Option<NonZeroU16>,
    receive_window_clamp: Option<NonZeroU16>,
    tcp_user_timeout_ms: Option<TcpUserTimeout>,
    tcp_notsent_lowat_bytes: Option<NonZeroU32>,
}

impl TcpOptions {
    fn parse(options: &DirectOutboundConfig) -> io::Result<Self> {
        let max_segment_size = validate_max_segment_size(options.max_segment_size)?;
        let receive_window_clamp = validate_tcp_option(
            options.receive_window_clamp,
            "receive_window_clamp",
            RECEIVE_WINDOW_CLAMP_MIN_BYTES,
            RECEIVE_WINDOW_CLAMP_MAX_BYTES,
        )?;
        let tcp_user_timeout_ms = validate_tcp_user_timeout(options.tcp_user_timeout_ms)?;
        let tcp_notsent_lowat_bytes = validate_tcp_notsent_lowat(options.tcp_notsent_lowat_bytes)?;
        Ok(Self {
            max_segment_size,
            receive_window_clamp,
            tcp_user_timeout_ms,
            tcp_notsent_lowat_bytes,
        })
    }
    fn configured(&self) -> bool {
        self.max_segment_size.is_some()
            || self.receive_window_clamp.is_some()
            || self.tcp_user_timeout_ms.is_some()
            || self.tcp_notsent_lowat_bytes.is_some()
    }
}

fn socket_protocol(
    options: &DirectOutboundConfig,
) -> io::Result<Option<ResolvedClientProxyConfig>> {
    let tcp = TcpOptions::parse(options)?;
    let padding =
        validate_ipv4_option_padding(options.udp_ipv4_option_padding_bytes, options.ip_family)?;
    let ip = validate_ip_socket_options(options)?;
    if !ip && !tcp.configured() && padding.is_none() && options.ip_family.is_none() {
        return Ok(None);
    }
    Ok(Some(direct_protocol(options, tcp, padding)))
}

fn direct_protocol(
    options: &DirectOutboundConfig,
    tcp: TcpOptions,
    padding: Option<Ipv4OptionPadding>,
) -> ResolvedClientProxyConfig {
    ResolvedClientProxyConfig::Direct {
        max_segment_size: tcp.max_segment_size,
        receive_window_clamp: tcp.receive_window_clamp,
        udp_dont_fragment: options.udp_dont_fragment,
        udp_allow_ipv4_fragmentation: options.udp_allow_ipv4_fragmentation,
        udp_ipv4_option_padding_bytes: padding,
        udp_hop_limit: options.udp_hop_limit,
        udp_hop_limit_datagrams: options.udp_hop_limit_datagrams,
        tcp_hop_limit: options.tcp_hop_limit,
        tcp_user_timeout_ms: tcp.tcp_user_timeout_ms,
        tcp_notsent_lowat_bytes: tcp.tcp_notsent_lowat_bytes,
        ip_family: options.ip_family,
    }
}

fn validate_fragmentation(options: &DirectOutboundConfig) -> io::Result<()> {
    if options.udp_allow_ipv4_fragmentation {
        if options.udp_dont_fragment {
            return Err(invalid(
                "udp_allow_ipv4_fragmentation conflicts with udp_dont_fragment",
            ));
        }
        if options.ip_family != Some(DirectIpFamily::Ipv4Only) {
            return Err(invalid(
                "udp_allow_ipv4_fragmentation requires ip_family: ipv4_only",
            ));
        }
    }
    Ok(())
}

fn validate_ip_socket_options(options: &DirectOutboundConfig) -> io::Result<bool> {
    if options.udp_hop_limit_datagrams.is_some() && options.udp_hop_limit.is_none() {
        return Err(invalid("udp_hop_limit_datagrams requires udp_hop_limit"));
    }
    validate_fragmentation(options)?;
    let ip_option = options
        .udp_dont_fragment
        .then_some("udp_dont_fragment")
        .or_else(|| options.udp_hop_limit.map(|_| "udp_hop_limit"))
        .or_else(|| options.tcp_hop_limit.map(|_| "tcp_hop_limit"))
        .or(options
            .udp_allow_ipv4_fragmentation
            .then_some("udp_allow_ipv4_fragmentation"));
    if !DIRECT_IP_OPTIONS_AVAILABLE && let Some(option) = ip_option {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{option} requires Linux or Windows"),
        ));
    }
    Ok(ip_option.is_some())
}

fn validate_ipv4_option_padding(
    bytes: Option<u8>,
    family: Option<DirectIpFamily>,
) -> io::Result<Option<Ipv4OptionPadding>> {
    let Some(bytes) = bytes else { return Ok(None) };
    if !DIRECT_IP_OPTIONS_AVAILABLE {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "udp_ipv4_option_padding_bytes requires Linux or Windows",
        ));
    }
    if family != Some(DirectIpFamily::Ipv4Only) {
        return Err(invalid(
            "udp_ipv4_option_padding_bytes requires ip_family: ipv4_only",
        ));
    }
    Ipv4OptionPadding::from_bytes(bytes)
        .map(Some)
        .ok_or_else(|| {
            invalid("udp_ipv4_option_padding_bytes must be a multiple of 4 from 4 to 40")
        })
}

fn validate_tcp_user_timeout(milliseconds: Option<u32>) -> io::Result<Option<TcpUserTimeout>> {
    let Some(milliseconds) = milliseconds else {
        return Ok(None);
    };
    if !DIRECT_TCP_OPTIONS_AVAILABLE {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tcp_user_timeout_ms requires Linux",
        ));
    }
    TcpUserTimeout::from_millis(milliseconds)
        .map(Some)
        .ok_or_else(|| {
            invalid(format!(
                "tcp_user_timeout_ms must be between {} and {}",
                TcpUserTimeout::MIN_MS,
                TcpUserTimeout::MAX_MS
            ))
        })
}

fn validate_tcp_notsent_lowat(bytes: Option<NonZeroU32>) -> io::Result<Option<NonZeroU32>> {
    if bytes.is_some() && !DIRECT_TCP_OPTIONS_AVAILABLE {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tcp_notsent_lowat_bytes requires Linux",
        ));
    }
    Ok(bytes)
}

fn require_profile(tcp: &DirectOutboundConfig) -> io::Result<()> {
    if tcp.tcp_inspection_timeout_ms.is_some() {
        return Err(invalid(
            "tcp_inspection_timeout_ms requires an inspectable TCP anti_dpi binding",
        ));
    }
    if tcp.tcp_inspection_max_bytes.is_some() {
        return Err(invalid(
            "tcp_inspection_max_bytes requires an inspectable TCP anti_dpi binding",
        ));
    }
    if tcp.tcp_reject_before_dial {
        return Err(invalid(TCP_REJECT_BEFORE_DIAL_REQUIRES));
    }
    Ok(())
}

fn bind_profile(
    tcp: &mut DirectOutboundConfig,
    profiles: &BTreeMap<String, AntiDpiProfileConfig>,
) -> io::Result<Option<AntiDpiProfileRef>> {
    let Some(binding) = tcp.anti_dpi.take() else {
        require_profile(tcp)?;
        return Ok(None);
    };
    let mut profile = AntiDpiProfileRef::new(binding);
    profile.bind(profiles)?;
    if let Some(milliseconds) = tcp.tcp_inspection_timeout_ms {
        profile.set_tcp_inspection_timeout(milliseconds)?;
    }
    if let Some(max_bytes) = tcp.tcp_inspection_max_bytes {
        profile.set_tcp_inspection_max_bytes(max_bytes)?;
    }
    if tcp.tcp_reject_before_dial {
        profile.set_tcp_reject_before_dial()?;
    }
    Ok(Some(profile))
}

fn validate_max_segment_size(value: Option<u16>) -> io::Result<Option<NonZeroU16>> {
    validate_tcp_option(
        value,
        "max_segment_size",
        MAX_SEGMENT_SIZE_MIN_BYTES,
        MAX_SEGMENT_SIZE_MAX_BYTES,
    )
}

fn validate_tcp_option(
    value: Option<u16>,
    name: &str,
    min_bytes: u16,
    max_bytes: u16,
) -> io::Result<Option<NonZeroU16>> {
    let Some(value) = value else { return Ok(None) };
    if !DIRECT_TCP_OPTIONS_AVAILABLE {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{name} requires Linux"),
        ));
    }
    NonZeroU16::new(value)
        .filter(|value| (min_bytes..=max_bytes).contains(&value.get()))
        .map(Some)
        .ok_or_else(|| {
            invalid(format!(
                "{name} must be between {min_bytes} and {max_bytes} bytes"
            ))
        })
}

fn single_group_reference(chains: &NoneOrSome<ClientChain>) -> Option<&str> {
    let mut chains = chains.iter();
    let mut hops = chains.next()?.hops.iter();
    match (hops.next(), hops.next(), chains.next()) {
        (Some(ClientChainHop::Single(ConfigSelection::GroupName(name))), None, None) => Some(name),
        _ => None,
    }
}

fn referenced_group_names(chains: &NoneOrSome<ClientChain>) -> impl Iterator<Item = &str> {
    chains
        .iter()
        .flat_map(|chain| chain.hops.iter().flat_map(ClientChainHop::selections))
        .filter_map(|selection| match selection {
            ConfigSelection::GroupName(name) => Some(name.as_str()),
            ConfigSelection::Config(_) => None,
        })
}

#[cfg(test)]
mod tests;
