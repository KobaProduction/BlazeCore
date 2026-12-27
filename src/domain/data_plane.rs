//! Select a tunnel data plane from adapter capabilities for the requested route.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelProtocol {
    WireGuard,
    AmneziaWgV3_1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plane {
    Userspace,
    Native,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Policy {
    #[default]
    Auto,
    Prefer(Plane),
    Require(Plane),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Traffic {
    TcpUdp,
    RawIp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    Direct,
    Proxy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Requirements {
    pub protocol: TunnelProtocol,
    pub role: Role,
    pub traffic: Traffic,
    /// The route needs to exchange plaintext IP packets with the core.
    pub packet_io: bool,
    pub carrier: Carrier,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capabilities {
    pub client: bool,
    pub server: bool,
    pub tcp_udp: bool,
    pub raw_ip: bool,
    pub packet_io: bool,
    pub proxy_carrier: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unavailable {
    Missing,
    AdapterNotBuilt,
    PermissionDenied,
    Unsupported,
    Protocol,
    Role,
    Traffic,
    PacketIo,
    ProxyCarrier,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub protocol: TunnelProtocol,
    /// Adapters evaluate availability for the configured profile and runtime.
    pub availability: Result<Capabilities, Unavailable>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidates {
    pub userspace: Candidate,
    pub native: Candidate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rejection {
    pub plane: Plane,
    pub reason: Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decision {
    pub plane: Plane,
    pub fallback_from: Option<Rejection>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoCompatiblePlane {
    pub first: Rejection,
    pub second: Option<Rejection>,
}

impl Candidates {
    fn check(self, plane: Plane, requirements: Requirements) -> Result<(), Rejection> {
        let candidate = match plane {
            Plane::Userspace => self.userspace,
            Plane::Native => self.native,
        };
        candidate
            .check(requirements)
            .map_err(|reason| Rejection { plane, reason })
    }
}

impl Candidate {
    fn check(self, requirements: Requirements) -> Result<(), Unavailable> {
        if self.protocol != requirements.protocol {
            return Err(Unavailable::Protocol);
        }
        self.availability?.check(requirements)
    }
}

impl Capabilities {
    fn check(self, requirements: Requirements) -> Result<(), Unavailable> {
        self.check_role(requirements.role)?;
        self.check_traffic(requirements.traffic)?;
        if requirements.packet_io && !self.packet_io {
            return Err(Unavailable::PacketIo);
        }
        if requirements.carrier == Carrier::Proxy && !self.proxy_carrier {
            return Err(Unavailable::ProxyCarrier);
        }
        Ok(())
    }

    fn check_role(self, role: Role) -> Result<(), Unavailable> {
        let role_supported = match role {
            Role::Client => self.client,
            Role::Server => self.server,
        };
        if !role_supported {
            return Err(Unavailable::Role);
        }
        Ok(())
    }

    fn check_traffic(self, traffic: Traffic) -> Result<(), Unavailable> {
        let traffic_supported = match traffic {
            Traffic::TcpUdp => self.tcp_udp,
            Traffic::RawIp => self.raw_ip,
        };
        if !traffic_supported {
            return Err(Unavailable::Traffic);
        }
        Ok(())
    }
}

impl Policy {
    fn order(self) -> (Plane, Option<Plane>) {
        match self {
            Policy::Auto | Policy::Prefer(Plane::Userspace) => {
                (Plane::Userspace, Some(Plane::Native))
            }
            Policy::Prefer(Plane::Native) => (Plane::Native, Some(Plane::Userspace)),
            Policy::Require(plane) => (plane, None),
        }
    }
}

pub fn resolve(
    requirements: Requirements,
    policy: Policy,
    candidates: Candidates,
) -> Result<Decision, NoCompatiblePlane> {
    let (first, second) = policy.order();
    let first = match candidates.check(first, requirements) {
        Ok(()) => {
            return Ok(Decision {
                plane: first,
                fallback_from: None,
            });
        }
        Err(rejection) => rejection,
    };
    candidates.fallback(requirements, first, second)
}

impl Candidates {
    fn fallback(
        self,
        requirements: Requirements,
        first: Rejection,
        second: Option<Plane>,
    ) -> Result<Decision, NoCompatiblePlane> {
        let second = second.ok_or(NoCompatiblePlane {
            first,
            second: None,
        })?;
        self.check(second, requirements)
            .map_err(|rejection| NoCompatiblePlane {
                first,
                second: Some(rejection),
            })?;
        Ok(Decision {
            plane: second,
            fallback_from: Some(first),
        })
    }
}

#[cfg(test)]
mod tests;
