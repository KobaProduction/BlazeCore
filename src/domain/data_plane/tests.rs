use super::*;

const ROUTE: Requirements = Requirements {
    protocol: TunnelProtocol::WireGuard,
    role: Role::Client,
    traffic: Traffic::TcpUdp,
    packet_io: true,
    carrier: Carrier::Direct,
};

const USERSPACE: Capabilities = Capabilities {
    client: true,
    server: true,
    tcp_udp: true,
    raw_ip: false,
    packet_io: true,
    proxy_carrier: true,
};

const NATIVE: Capabilities = Capabilities {
    raw_ip: true,
    proxy_carrier: false,
    ..USERSPACE
};

fn candidates(native: Result<Capabilities, Unavailable>) -> Candidates {
    Candidates {
        userspace: Candidate {
            protocol: TunnelProtocol::WireGuard,
            availability: Ok(USERSPACE),
        },
        native: Candidate {
            protocol: TunnelProtocol::WireGuard,
            availability: native,
        },
    }
}

#[test]
fn auto_keeps_the_compatible_userspace_path() {
    assert_eq!(
        resolve(ROUTE, Policy::Auto, candidates(Ok(NATIVE))),
        Ok(Decision {
            plane: Plane::Userspace,
            fallback_from: None,
        })
    );
}

#[test]
fn prefer_native_selects_it_when_the_route_is_compatible() {
    assert_eq!(
        resolve(ROUTE, Policy::Prefer(Plane::Native), candidates(Ok(NATIVE))),
        Ok(Decision {
            plane: Plane::Native,
            fallback_from: None,
        })
    );
}

#[test]
fn proxy_carrier_rejects_a_native_path_for_that_route() {
    let proxy_route = Requirements {
        carrier: Carrier::Proxy,
        ..ROUTE
    };
    assert_native_fallback(
        proxy_route,
        candidates(Ok(NATIVE)),
        Unavailable::ProxyCarrier,
    );
}

fn native_rejection(reason: Unavailable) -> Rejection {
    Rejection {
        plane: Plane::Native,
        reason,
    }
}

fn assert_native_required(route: Requirements, available: Candidates, reason: Unavailable) {
    let first = native_rejection(reason);
    assert_eq!(
        resolve(route, Policy::Require(Plane::Native), available),
        Err(NoCompatiblePlane {
            first,
            second: None
        })
    );
}

fn assert_native_fallback(route: Requirements, available: Candidates, reason: Unavailable) {
    assert_eq!(
        resolve(route, Policy::Prefer(Plane::Native), available),
        Ok(Decision {
            plane: Plane::Userspace,
            fallback_from: Some(native_rejection(reason)),
        })
    );
    assert_native_required(route, available, reason);
}

#[test]
fn server_requires_a_provider_supporting_the_inbound_role() {
    let server = Requirements {
        role: Role::Server,
        ..ROUTE
    };
    let client_only = Capabilities {
        server: false,
        ..NATIVE
    };
    assert_native_required(server, candidates(Ok(client_only)), Unavailable::Role);
}

#[test]
fn availability_reasons_survive_preference_and_requirement() {
    for reason in [
        Unavailable::Missing,
        Unavailable::AdapterNotBuilt,
        Unavailable::PermissionDenied,
        Unavailable::Unsupported,
    ] {
        assert_native_fallback(ROUTE, candidates(Err(reason)), reason);
    }
}

#[test]
fn fallback_requires_the_requested_tunnel_protocol() {
    let route = Requirements {
        protocol: TunnelProtocol::AmneziaWgV3_1,
        ..ROUTE
    };
    let mut available = candidates(Err(Unavailable::Missing));
    available.native.protocol = TunnelProtocol::AmneziaWgV3_1;
    assert_eq!(
        resolve(route, Policy::Prefer(Plane::Native), available),
        Err(NoCompatiblePlane {
            first: Rejection {
                plane: Plane::Native,
                reason: Unavailable::Missing,
            },
            second: Some(Rejection {
                plane: Plane::Userspace,
                reason: Unavailable::Protocol,
            }),
        })
    );
}

fn userspace_traffic_rejection() -> Rejection {
    Rejection {
        plane: Plane::Userspace,
        reason: Unavailable::Traffic,
    }
}

fn without_packet_io() -> Candidates {
    candidates(Ok(Capabilities {
        packet_io: false,
        ..NATIVE
    }))
}

#[test]
fn raw_ip_and_packet_io_are_independent_capabilities() {
    let route = Requirements {
        traffic: Traffic::RawIp,
        ..ROUTE
    };
    let available = without_packet_io();
    let first = userspace_traffic_rejection();
    let second = Some(native_rejection(Unavailable::PacketIo));
    assert_eq!(
        resolve(route, Policy::Auto, available),
        Err(NoCompatiblePlane { first, second })
    );
    let raw = Requirements {
        packet_io: false,
        ..route
    };
    let expected = Decision {
        plane: Plane::Native,
        fallback_from: Some(first),
    };
    assert_eq!(resolve(raw, Policy::Auto, available), Ok(expected));
}
