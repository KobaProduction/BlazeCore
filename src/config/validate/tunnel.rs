use super::*;
use crate::config::types::tun::TunRecord;
use std::io;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TunDevice {
    Attached,
    Standalone,
    #[cfg(target_os = "linux")]
    Bridge,
}
impl TunDevice {
    pub(super) fn select(_output: &ValidatedConfigs, _config: &TunConfig, attached: bool) -> Self {
        if attached {
            return Self::Attached;
        }
        #[cfg(target_os = "linux")]
        if _output
            .linux_wireguard
            .as_ref()
            .and_then(|native| native.packet_bridge_name())
            .is_some_and(|name| _config.device_name.as_deref() == Some(name))
        {
            return Self::Bridge;
        }
        Self::Standalone
    }
}

pub(super) fn resolve_tun_config(
    mut config: TunConfig,
    bindings: &Bindings<'_>,
    device: TunDevice,
) -> io::Result<ResolvedTunConfig> {
    prepare(&mut config, device)?;
    let rules = bindings.resolve(config.rules)?;
    let packet_rules = bindings.resolve(config.packet_rules)?;
    let dns = resolve_dns_binding(config.dns);
    let settings = rebind_record!(TunRecord,config,{rules,packet_rules,dns},
        stack, icmp_probe, source_prefixes, raw_destinations,
        auto_route, auto_redirect, auto_dns, addresses, route_address, route_exclude_address,
        bootstrap_dns, linux, dns_hijack, name, sniff, segmentation_offload, resource_limits,
        packet_information, device_name, device_fd, address, netmask, destination, mtu,
        tcp_enabled, udp_enabled, icmp_enabled,
    );
    Ok(ResolvedTunConfig {
        packet_port: None,
        #[cfg(target_os = "linux")]
        linux_packet_bridge: false,
        #[cfg(windows)]
        windows_packet_bridge: None,
        settings,
    })
}

fn prepare(config: &mut TunConfig, device: TunDevice) -> io::Result<()> {
    let attached = device == TunDevice::Attached;
    validate_tun_mode(config)?;
    config.resource_limits.validate()?;
    check_probe(config)?;
    check_offload(config, attached)?;
    if !config.tcp_enabled && config.icmp_enabled {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN: TCP must be enabled for ICMP",
        ));
    }
    validate_tun_device(config, device)
}

fn check_probe(config: &TunConfig) -> io::Result<()> {
    if let Some(probe) = &config.icmp_probe
        && (!cfg!(all(
            any(feature = "flow-stack", not(target_os = "linux")),
            any(feature = "wireguard", feature = "amneziawg")
        )) || !probe.listen.ip().is_loopback()
            || probe.listen.port() == 0
            || probe.secret.len() != 64
            || !probe.secret.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "invalid TUN ICMP probe listener",
        ));
    }

    Ok(())
}
fn check_offload(config: &TunConfig, attached: bool) -> io::Result<()> {
    if config.segmentation_offload == Some(true)
        && (!cfg!(target_os = "linux")
            || attached
            || config.device_fd.is_some()
            || config.packet_information == Some(true))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "TUN segmentation offload requires a created Linux device without packet information",
        ));
    }

    Ok(())
}

fn validate_tun_mode(config: &mut TunConfig) -> std::io::Result<()> {
    config.stack.validate_compiled_support()?;
    if config.stack.uses_packets() {
        crate::config::raw_tun::validate_source(config)?;
        config.segmentation_offload = Some(false);
    } else if !config.source_prefixes.is_empty() {
        return Err(std::io::Error::other(
            "source_prefixes requires TUN stack: raw_ip or hybrid",
        ));
    }
    if config.stack != crate::config::tun::TunStack::Hybrid
        && (!config.raw_destinations.is_empty() || !config.packet_rules.is_unspecified())
    {
        return Err(std::io::Error::other(
            "raw_destinations and packet_rules require a hybrid TUN",
        ));
    }
    Ok(())
}

fn validate_tun_device(config: &TunConfig, device: TunDevice) -> io::Result<()> {
    use std::io::{Error, ErrorKind};
    if device == TunDevice::Attached {
        return check_attached(config);
    }
    if missing_linux_device(config, device) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "TUN on Linux requires either 'device_fd' or both 'device_name' and 'address'",
        ));
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    if config.device_fd.is_none() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "descriptor-based mobile TUN requires device_fd",
        ));
    }
    Ok(())
}

fn missing_linux_device(config: &TunConfig, device: TunDevice) -> bool {
    cfg!(target_os = "linux")
        && device == TunDevice::Standalone
        && !config.auto_route
        && config.device_fd.is_none()
        && (config.device_name.is_none() || config.address.is_none())
}

fn check_attached(config: &TunConfig) -> io::Result<()> {
    use std::io::{Error, ErrorKind};
    if config.device_fd.is_some() || config.packet_information == Some(true) {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "attached mobile TUN requires unframed packets without device_fd",
        ));
    }

    Ok(())
}
