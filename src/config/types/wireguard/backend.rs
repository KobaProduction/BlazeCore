use super::*;

pub(crate) fn resolve_backend(
    backend: WireguardBackendPolicy,
    amnezia: Option<&AmneziaConfig>,
    has_carrier: bool,
    role: Role,
) -> io::Result<WireguardBackendPlan> {
    resolve_backend_for(backend, amnezia, has_carrier, role, Traffic::TcpUdp)
}

pub(super) fn resolve_backend_for(
    backend: WireguardBackendPolicy,
    amnezia: Option<&AmneziaConfig>,
    has_carrier: bool,
    role: Role,
    traffic: Traffic,
) -> io::Result<WireguardBackendPlan> {
    let (protocol, provider, enabled) = provider_for(amnezia.is_some());
    let carrier = if has_carrier {
        Carrier::Proxy
    } else {
        Carrier::Direct
    };
    let requirements = Requirements {
        protocol,
        role,
        traffic,
        packet_io: true,
        carrier,
    };
    let candidates = candidates(protocol, availability(enabled, traffic));
    let decision = data_plane::resolve(requirements, backend.selection_policy(), candidates)
        .map_err(|error| backend_selection_error(error, amnezia.is_some(), role))?;
    finish_selection(decision.plane, provider, decision.fallback_from)
}

fn finish_selection(
    plane: Plane,
    provider: WireguardProvider,
    fallback_from: Option<data_plane::Rejection>,
) -> io::Result<WireguardBackendPlan> {
    // A native decision must acquire a corresponding runtime factory before
    // its candidate can be registered.
    match plane {
        Plane::Userspace => Ok(WireguardBackendPlan {
            provider,
            fallback_from,
        }),
        Plane::Native => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native WireGuard backend has no runtime adapter",
        )),
    }
}

fn provider_for(amnezia: bool) -> (TunnelProtocol, WireguardProvider, bool) {
    if amnezia {
        (
            TunnelProtocol::AmneziaWgV3_1,
            WireguardProvider::AwgTun,
            cfg!(feature = "amneziawg"),
        )
    } else {
        (
            TunnelProtocol::WireGuard,
            WireguardProvider::GotaTun,
            cfg!(feature = "wireguard"),
        )
    }
}
fn availability(enabled: bool, traffic: Traffic) -> Result<Capabilities, Unavailable> {
    match (enabled, cfg!(any(unix, windows))) {
        (_, false) => Err(Unavailable::Unsupported),
        (false, true) => Err(Unavailable::Missing),
        (true, true) => Ok(Capabilities {
            client: true,
            server: true,
            tcp_udp: traffic == Traffic::TcpUdp,
            raw_ip: traffic == Traffic::RawIp,
            packet_io: true,
            proxy_carrier: true,
        }),
    }
}
fn candidates(
    protocol: TunnelProtocol,
    availability: Result<Capabilities, Unavailable>,
) -> Candidates {
    Candidates {
        userspace: Candidate {
            protocol,
            availability,
        },
        native: Candidate {
            protocol,
            availability: Err(Unavailable::AdapterNotBuilt),
        },
    }
}
fn backend_selection_error(
    error: data_plane::NoCompatiblePlane,
    amnezia: bool,
    role: Role,
) -> io::Error {
    if error.first.plane == Plane::Userspace {
        return userspace_backend_error(error.first.reason, amnezia);
    }
    let native = native_error(error.first.reason, amnezia, role);
    let message = match error.second {
        Some(rejection) => format!(
            "{native}. {}",
            userspace_backend_error(rejection.reason, amnezia),
        ),
        None => native,
    };
    io::Error::new(io::ErrorKind::Unsupported, message)
}
fn native_error(reason: Unavailable, amnezia: bool, role: Role) -> String {
    let protocol = if amnezia {
        "AmneziaWG 3.1"
    } else {
        "WireGuard"
    };
    let role = match role {
        Role::Client => "client",
        Role::Server => "server",
    };
    let reason = backend_rejection_reason(reason);
    format!("{protocol} {role} native backend unavailable ({reason})")
}
pub(crate) fn backend_rejection_reason(reason: Unavailable) -> &'static str {
    match reason {
        Unavailable::Missing => "required component is missing",
        Unavailable::AdapterNotBuilt => "adapter is not built",
        Unavailable::PermissionDenied => "permission denied",
        Unavailable::Unsupported => "platform is unsupported",
        Unavailable::Protocol => "tunnel profile is incompatible",
        Unavailable::Role => "endpoint role is unsupported",
        Unavailable::Traffic => "required traffic is unsupported",
        Unavailable::PacketIo => "required packet I/O is unsupported",
        Unavailable::ProxyCarrier => "configured proxy carrier is unsupported",
    }
}

fn userspace_backend_error(reason: Unavailable, amnezia: bool) -> io::Error {
    match reason {
        Unavailable::Unsupported => io::Error::new(
            io::ErrorKind::Unsupported,
            "WireGuard requires Unix or Windows",
        ),
        Unavailable::Missing => backend_unavailable(amnezia),
        _ => io::Error::new(
            io::ErrorKind::Unsupported,
            "userspace WireGuard backend is incompatible with the required data path",
        ),
    }
}

pub(crate) fn backend_unavailable(amnezia: bool) -> io::Error {
    let message = if amnezia {
        "AmneziaWG requires the amneziawg Cargo feature"
    } else {
        "WireGuard requires the wireguard Cargo feature"
    };
    io::Error::new(io::ErrorKind::Unsupported, message)
}
