use super::*;
pub(super) async fn family(
    socket: &mut GenericNetlink,
    protocol: Protocol,
    policy: WireguardBackendPolicy,
) -> io::Result<WireguardFamily> {
    match socket.tunnel_family(protocol).await? {
        Some(family) => Ok(family),
        None => Err(native_error(protocol, policy, Unavailable::Missing)),
    }
}

pub(super) fn map_probe_error(
    protocol: Protocol,
    policy: WireguardBackendPolicy,
    error: io::Error,
) -> io::Error {
    if error.kind() == io::ErrorKind::PermissionDenied {
        native_error(protocol, policy, Unavailable::PermissionDenied)
    } else {
        error
    }
}

fn native_error(
    protocol: Protocol,
    policy: WireguardBackendPolicy,
    reason: Unavailable,
) -> io::Error {
    resolve_native(protocol, policy, Err(reason))
        .err()
        .unwrap_or_else(|| io::Error::other("native WireGuard unexpectedly resolved"))
}

fn resolve_native(
    backend_protocol: Protocol,
    policy: WireguardBackendPolicy,
    status: Result<(), Unavailable>,
) -> io::Result<()> {
    resolve_native_for_role(backend_protocol, policy, Role::Client, status)
}
pub(super) fn resolve_native_for_role(
    backend_protocol: Protocol,
    policy: WireguardBackendPolicy,
    role: Role,
    status: Result<(), Unavailable>,
) -> io::Result<()> {
    let protocol = backend_protocol.tunnel_protocol();
    let policy = if policy == WireguardBackendPolicy::RequireNative {
        Policy::Require(Plane::Native)
    } else {
        Policy::Prefer(Plane::Native)
    };
    let requirements = Requirements {
        protocol,
        role,
        traffic: Traffic::RawIp,
        packet_io: false,
        carrier: Carrier::Direct,
    };
    let candidates = candidates(backend_protocol, status);
    data_plane::resolve(requirements, policy, candidates)
        .map(|_| ())
        .map_err(|error| unavailable(backend_protocol, error.first.reason, error.second.is_some()))
}
fn candidates(backend: Protocol, status: Result<(), Unavailable>) -> Candidates {
    let protocol = backend.tunnel_protocol();
    Candidates {
        userspace: Candidate {
            protocol,
            availability: Err(Unavailable::Unsupported),
        },
        native: Candidate {
            protocol,
            availability: status.map(|_| Capabilities {
                client: true,
                server: true,
                tcp_udp: false,
                raw_ip: true,
                packet_io: false,
                proxy_carrier: false,
            }),
        },
    }
}
fn unavailable(backend_protocol: Protocol, reason: Unavailable, no_equivalent: bool) -> io::Error {
    let kind = error_kind(reason);
    let description = match reason {
        Unavailable::Missing => "kernel family is not registered",
        _ => crate::config::wireguard::backend_rejection_reason(reason),
    };
    let fallback = if no_equivalent {
        "; no equivalent portable operator-owned IP interface"
    } else {
        ""
    };
    io::Error::new(
        kind,
        format!(
            "native Linux {} is unavailable ({description}){fallback}",
            backend_protocol.label()
        ),
    )
}

fn error_kind(reason: Unavailable) -> io::ErrorKind {
    if reason == Unavailable::PermissionDenied {
        io::ErrorKind::PermissionDenied
    } else {
        io::ErrorKind::Unsupported
    }
}
