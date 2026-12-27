use super::*;
use crate::config::composition::invalid;
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum ProfileBinding {
    Named(String),
    ByTransport(TransportProfileNames),
    ByTcpProtocol(ProtocolTransportProfileNames),
    ByUdpProtocol(UdpProtocolBindingNames),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TransportProfileNames {
    tcp: String,
    udp: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProtocolTransportProfileNames {
    tcp: TcpProtocolProfileNames,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    udp: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TcpProtocolProfileNames {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tls: Option<ProtocolBranchConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    http: Option<ProtocolBranchConfig>,
    #[serde(default, skip_serializing_if = "UnmatchedProtocolConfig::is_pass")]
    unmatched: UnmatchedProtocolConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UdpProtocolBindingNames {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tcp: Option<TcpProfileNames>,
    udp: UdpProtocolProfileNames,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum TcpProfileNames {
    Fixed(String),
    ByProtocol(TcpProtocolProfileNames),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UdpProtocolProfileNames {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quic: Option<ProtocolBranchConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    discord: Option<ProtocolBranchConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stun: Option<ProtocolBranchConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wireguard: Option<ProtocolBranchConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dtls: Option<ProtocolBranchConfig>,
    #[serde(default, skip_serializing_if = "UnmatchedProtocolConfig::is_pass")]
    unmatched: UnmatchedProtocolConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum ProtocolBranchConfig {
    Named(String),
    Action(ProtocolActionConfig),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum ProtocolActionConfig {
    Pass {},
    Reject {},
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum UnmatchedProtocolConfig {
    #[default]
    Pass,
    Reject,
}

impl UnmatchedProtocolConfig {
    fn is_pass(&self) -> bool {
        *self == Self::Pass
    }
}

impl From<UnmatchedProtocolConfig> for UnmatchedProtocol {
    fn from(config: UnmatchedProtocolConfig) -> Self {
        match config {
            UnmatchedProtocolConfig::Pass => Self::Pass,
            UnmatchedProtocolConfig::Reject => Self::Reject,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(transparent)]
pub struct AntiDpiProfileRef {
    #[serde(skip)]
    pub(in crate::config) required: bool,
    binding: ProfileBinding,
    #[serde(skip)]
    strategies: Option<ProfileStrategies>,
}

impl AntiDpiProfileRef {
    pub(in crate::config) fn for_rule(binding: ProfileBinding, required: bool) -> Self {
        Self {
            required,
            ..Self::new(binding)
        }
    }

    pub(in crate::config) fn new(binding: ProfileBinding) -> Self {
        Self {
            binding,
            required: false,
            strategies: None,
        }
    }

    pub(in crate::config) fn bind(
        &mut self,
        profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    ) -> io::Result<()> {
        let mut strategies = match &self.binding {
            ProfileBinding::Named(name) => {
                ProfileStrategies::single(resolve_profile(profiles, name)?)
            }
            ProfileBinding::ByTransport(names) => bind_transport_profiles(profiles, names)?,
            ProfileBinding::ByTcpProtocol(names) => {
                let udp = names
                    .udp
                    .as_deref()
                    .map(|name| resolve_udp_profile(profiles, name))
                    .transpose()?;
                bind_tcp_protocol_profiles(profiles, &names.tcp, udp)?
            }
            ProfileBinding::ByUdpProtocol(names) => bind_udp_protocol_profiles(profiles, names)?,
        };
        if self.required {
            strategies.require_processing();
        }
        self.strategies = Some(strategies);
        Ok(())
    }
    pub(crate) fn strategies(&self) -> io::Result<&ProfileStrategies> {
        self.strategies
            .as_ref()
            .ok_or_else(|| crate::config::composition::invalid("unbound anti_dpi profile"))
    }

    pub(in crate::config) fn set_tcp_inspection_timeout(
        &mut self,
        milliseconds: u16,
    ) -> io::Result<()> {
        use blazecore_domain::anti_dpi::TcpInspectionBudget;

        let budget = TcpInspectionBudget::from_millis(milliseconds).ok_or_else(|| {
            invalid(format!(
                "tcp_inspection_timeout_ms must be 1..={}",
                TcpInspectionBudget::MAX_MS
            ))
        })?;
        let strategies = self
            .strategies
            .as_mut()
            .ok_or_else(|| invalid("unbound anti_dpi profile"))?;
        if !strategies.set_tcp_inspection_budget(budget) {
            return Err(invalid(
                "tcp_inspection_timeout_ms requires an inspectable TCP anti_dpi binding",
            ));
        }
        Ok(())
    }

    pub(in crate::config) fn set_tcp_inspection_max_bytes(
        &mut self,
        max_bytes: u32,
    ) -> io::Result<()> {
        use blazecore_domain::anti_dpi::TcpInspectionLimit;

        let limit = TcpInspectionLimit::from_bytes(max_bytes).ok_or_else(|| {
            invalid(format!(
                "tcp_inspection_max_bytes must be 1..={}",
                TcpInspectionLimit::MAX_BYTES
            ))
        })?;
        let strategies = self
            .strategies
            .as_mut()
            .ok_or_else(|| invalid("unbound anti_dpi profile"))?;
        if !strategies.set_tcp_inspection_limit(limit) {
            return Err(invalid(
                "tcp_inspection_max_bytes requires an inspectable TCP anti_dpi binding",
            ));
        }
        Ok(())
    }

    pub(in crate::config) fn set_tcp_reject_before_dial(&mut self) -> io::Result<()> {
        let strategies = self
            .strategies
            .as_mut()
            .ok_or_else(|| invalid("unbound anti_dpi profile"))?;
        if !strategies.set_tcp_reject_before_dial() {
            return Err(invalid(TCP_REJECT_BEFORE_DIAL_REQUIRES));
        }
        Ok(())
    }
}
fn bind_transport_profiles(
    profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    names: &TransportProfileNames,
) -> io::Result<ProfileStrategies> {
    let tcp = resolve_profile(profiles, &names.tcp)?;
    if tcp.is_udp() {
        return Err(invalid("anti_dpi.tcp requires a TCP profile"));
    }
    let udp = resolve_udp_profile(profiles, &names.udp)?;
    ProfileStrategies::tcp_and_udp(tcp, udp)
        .ok_or_else(|| invalid("anti_dpi.tcp requires a TCP profile"))
}

fn resolve_udp_profile(
    profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    name: &str,
) -> io::Result<DatagramStrategy> {
    resolve_profile(profiles, name)?
        .datagram()
        .ok_or_else(|| crate::config::composition::invalid("anti_dpi.udp requires a UDP profile"))
}

fn resolve_protocol_branch<T>(
    branch: Option<&ProtocolBranchConfig>,
    resolve: impl FnOnce(&str) -> io::Result<T>,
) -> io::Result<Option<ProtocolBranch<T>>> {
    match branch {
        Some(ProtocolBranchConfig::Named(name)) => {
            resolve(name).map(ProtocolBranch::Profile).map(Some)
        }
        Some(ProtocolBranchConfig::Action(ProtocolActionConfig::Pass {})) => {
            Ok(Some(ProtocolBranch::Pass))
        }
        Some(ProtocolBranchConfig::Action(ProtocolActionConfig::Reject {})) => {
            Ok(Some(ProtocolBranch::Reject))
        }
        None => Ok(None),
    }
}

fn bind_tcp_protocol_profiles(
    profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    names: &TcpProtocolProfileNames,
    udp: Option<DatagramStrategy>,
) -> io::Result<ProfileStrategies> {
    if ![names.tls.as_ref(), names.http.as_ref()]
        .into_iter()
        .flatten()
        .any(|branch| matches!(branch, ProtocolBranchConfig::Named(_)))
    {
        return Err(invalid(
            "anti_dpi.tcp requires at least one of tls or http to name a profile",
        ));
    }
    let resolve = |name: &str| resolve_profile(profiles, name);
    let tls = resolve_protocol_branch(names.tls.as_ref(), resolve)?;
    let http = resolve_protocol_branch(names.http.as_ref(), resolve)?;
    ProfileStrategies::tcp_by_protocol_branches(tls, http, udp, names.unmatched.into())
        .ok_or_else(|| invalid("anti_dpi.tcp.tls and anti_dpi.tcp.http require TCP profiles"))
}

fn bind_udp_protocol_profiles(
    profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    names: &UdpProtocolBindingNames,
) -> io::Result<ProfileStrategies> {
    let udp = names.udp.resolve(profiles)?;
    let tcp = match &names.tcp {
        None => None,
        Some(TcpProfileNames::Fixed(name)) => {
            Some(ProfileStrategies::single(resolve_profile(profiles, name)?))
        }
        Some(TcpProfileNames::ByProtocol(names)) => {
            Some(bind_tcp_protocol_profiles(profiles, names, None)?)
        }
    };
    ProfileStrategies::udp_by_protocol(tcp, udp)
        .ok_or_else(|| invalid("anti_dpi.tcp requires a TCP profile"))
}

type Profiles = BTreeMap<String, AntiDpiProfileConfig>;
impl UdpProtocolProfileNames {
    fn resolve(&self, profiles: &Profiles) -> io::Result<UdpProtocolProfiles> {
        let branches = blazecore_domain::anti_dpi::UdpBranches {
            quic: resolve_protocol_branch(self.quic.as_ref(), |name| quic(profiles, name))?,
            discord: resolve_protocol_branch(self.discord.as_ref(), |name| {
                discord(profiles, name)
            })?,
            stun: resolve_protocol_branch(self.stun.as_ref(), |name| stun(profiles, name))?,
            wireguard: resolve_protocol_branch(self.wireguard.as_ref(), |name| {
                wireguard(profiles, name)
            })?,
            dtls: resolve_protocol_branch(self.dtls.as_ref(), |name| dtls(profiles, name))?,
        };
        UdpProtocolProfiles::with_quic_profile(branches, self.unmatched.into())
        .ok_or_else(|| {
            invalid(
                "anti_dpi.udp requires at least one of quic, discord, stun, wireguard, or dtls to name a profile",
            )
        })
    }
}
fn quic(profiles: &Profiles, name: &str) -> io::Result<QuicUdpProfile> {
    match resolve_profile(profiles, name)?.datagram() {
        Some(DatagramStrategy::QuicInitialRepeat(budget)) => Ok(QuicUdpProfile::Repeat(budget)),
        Some(DatagramStrategy::QuicInitialReorder(budget)) => Ok(QuicUdpProfile::Reorder(budget)),
        _ => Err(invalid(
            "anti_dpi.udp.quic requires quic_initial_repeat or quic_initial_reorder",
        )),
    }
}

fn discord(profiles: &Profiles, name: &str) -> io::Result<OneShotRepeatBudget> {
    match resolve_profile(profiles, name)?.datagram() {
        Some(DatagramStrategy::DiscordDiscoveryRepeat(budget)) => Ok(budget),
        _ => Err(invalid(
            "anti_dpi.udp.discord requires discord_discovery_repeat",
        )),
    }
}

fn stun(profiles: &Profiles, name: &str) -> io::Result<OneShotRepeatBudget> {
    match resolve_profile(profiles, name)?.datagram() {
        Some(DatagramStrategy::StunBindingRepeat(budget)) => Ok(budget),
        _ => Err(invalid("anti_dpi.udp.stun requires stun_binding_repeat")),
    }
}

fn wireguard(profiles: &Profiles, name: &str) -> io::Result<OneShotRepeatBudget> {
    let strategy = resolve_profile(profiles, name)?;
    match strategy.datagram() {
        Some(DatagramStrategy::WireguardInitiationRepeat(budget)) => Ok(budget),
        _ => Err(invalid(
            "anti_dpi.udp.wireguard requires wireguard_initiation_repeat",
        )),
    }
}

fn dtls(profiles: &Profiles, name: &str) -> io::Result<DtlsRepeatBudget> {
    let strategy = resolve_profile(profiles, name)?;
    match strategy.datagram() {
        Some(DatagramStrategy::DtlsClientHelloRepeat(budget)) => Ok(budget),
        _ => Err(invalid(
            "anti_dpi.udp.dtls requires dtls_client_hello_repeat",
        )),
    }
}
