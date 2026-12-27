use core::num::NonZeroU16;

mod datagram;
mod markers;
mod profiles;
mod stream;
mod udp_profiles;

pub use datagram::*;
pub use markers::*;
pub use profiles::*;
pub use stream::*;
pub use udp_profiles::*;

/// The strategy fixed for an outbound connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    Stream(StreamStrategy),
    HttpHostCase(HttpHostCase),
    TcpPipeline {
        prepare: TcpPreparation,
        write: TcpWritePlan,
    },
    Datagram(DatagramStrategy),
}

/// Canonical strategy identifier shared by configuration discovery and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrategyKind {
    HttpHostCase,
    TcpClientHelloChunk,
    TcpHostnameSplit,
    TcpPipeline,
    TcpWriteSplit,
    TlsClientHelloCoalesce,
    TlsClientHelloRecordVersion,
    TlsRecordSplit,
    DiscordDiscoveryRepeat,
    DtlsClientHelloRepeat,
    QuicInitialReorder,
    QuicInitialRepeat,
    StunBindingRepeat,
    UdpInitialRepeat,
    WireguardInitiationRepeat,
}

impl StrategyKind {
    pub const TCP: &[Self] = &[
        Self::HttpHostCase,
        Self::TcpClientHelloChunk,
        Self::TcpHostnameSplit,
        Self::TcpPipeline,
        Self::TcpWriteSplit,
        Self::TlsClientHelloCoalesce,
        Self::TlsClientHelloRecordVersion,
        Self::TlsRecordSplit,
    ];
    pub const UDP: &[Self] = &[
        Self::DiscordDiscoveryRepeat,
        Self::DtlsClientHelloRepeat,
        Self::QuicInitialReorder,
        Self::QuicInitialRepeat,
        Self::StunBindingRepeat,
        Self::UdpInitialRepeat,
        Self::WireguardInitiationRepeat,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HttpHostCase => "http_host_case",
            Self::TcpClientHelloChunk => "tcp_client_hello_chunk",
            Self::TcpHostnameSplit => "tcp_hostname_split",
            Self::TcpPipeline => "tcp_pipeline",
            Self::TcpWriteSplit => "tcp_write_split",
            Self::TlsClientHelloCoalesce => "tls_client_hello_coalesce",
            Self::TlsClientHelloRecordVersion => "tls_client_hello_record_version",
            Self::TlsRecordSplit => "tls_record_split",
            udp => udp.udp_name(),
        }
    }

    const fn udp_name(self) -> &'static str {
        match self {
            Self::DiscordDiscoveryRepeat => "discord_discovery_repeat",
            Self::DtlsClientHelloRepeat => "dtls_client_hello_repeat",
            Self::QuicInitialReorder => "quic_initial_reorder",
            Self::QuicInitialRepeat => "quic_initial_repeat",
            Self::StunBindingRepeat => "stun_binding_repeat",
            Self::UdpInitialRepeat => "udp_initial_repeat",
            Self::WireguardInitiationRepeat => "wireguard_initiation_repeat",
            _ => unreachable!(),
        }
    }
}

impl StreamStrategy {
    fn kind(&self) -> StrategyKind {
        match self {
            Self::TcpClientHelloChunk(_) => StrategyKind::TcpClientHelloChunk,
            Self::TcpHostnameSplit(_) => StrategyKind::TcpHostnameSplit,
            Self::TcpWriteSplit(_) => StrategyKind::TcpWriteSplit,
            Self::TlsClientHelloCoalesce => StrategyKind::TlsClientHelloCoalesce,
            Self::TlsClientHelloRecordVersion(_) => StrategyKind::TlsClientHelloRecordVersion,
            Self::TlsRecordSplit(_) => StrategyKind::TlsRecordSplit,
        }
    }
}

impl DatagramStrategy {
    fn kind(&self) -> StrategyKind {
        match self {
            Self::DiscordDiscoveryRepeat(_) => StrategyKind::DiscordDiscoveryRepeat,
            Self::DtlsClientHelloRepeat(_) => StrategyKind::DtlsClientHelloRepeat,
            Self::QuicInitialRepeat(_) => StrategyKind::QuicInitialRepeat,
            Self::QuicInitialReorder(_) => StrategyKind::QuicInitialReorder,
            Self::StunBindingRepeat(_) => StrategyKind::StunBindingRepeat,
            Self::UdpInitialRepeat(_) => StrategyKind::UdpInitialRepeat,
            Self::WireguardInitiationRepeat(_) => StrategyKind::WireguardInitiationRepeat,
        }
    }
}

impl Strategy {
    fn needs_tcp_inspection(self) -> bool {
        self.http_host_case().is_some()
            || self.needs_tls_split_markers()
            || self.needs_tls_chunk_inspection()
            || self.client_hello_record_version().is_some()
            || self.coalesces_client_hello()
            || self.hostname_write_plan().is_some()
            || self.client_hello_chunk().is_some()
    }
    pub fn kind(&self) -> StrategyKind {
        match self {
            Self::HttpHostCase(_) => StrategyKind::HttpHostCase,
            Self::TcpPipeline { .. } => StrategyKind::TcpPipeline,
            Self::Stream(strategy) => strategy.kind(),
            Self::Datagram(strategy) => strategy.kind(),
        }
    }

    pub fn is_udp(&self) -> bool {
        self.datagram().is_some()
    }

    pub fn datagram(&self) -> Option<DatagramStrategy> {
        match self {
            Self::Stream(_) | Self::HttpHostCase(_) | Self::TcpPipeline { .. } => None,
            Self::Datagram(strategy) => Some(*strategy),
        }
    }

    pub fn http_host_case(self) -> Option<HttpHostCase> {
        match self {
            Self::HttpHostCase(settings)
            | Self::TcpPipeline {
                prepare: TcpPreparation::HttpHostCase(settings),
                ..
            } => Some(settings),
            _ => None,
        }
    }

    pub fn needs_tls_split_markers(self) -> bool {
        self.tls_record_plan()
            .is_some_and(TlsRecordPlan::uses_tls_markers)
    }

    fn needs_tls_chunk_inspection(self) -> bool {
        self.tls_record_plan()
            .and_then(TlsRecordPlan::client_hello_chunk_bytes)
            .is_some()
    }

    pub fn tls_record_plan(self) -> Option<TlsRecordPlan> {
        match self {
            Self::Stream(StreamStrategy::TlsRecordSplit(plan))
            | Self::TcpPipeline {
                prepare: TcpPreparation::TlsRecordSplit(plan),
                ..
            } => Some(plan),
            _ => None,
        }
    }

    pub fn coalesces_client_hello(&self) -> bool {
        matches!(
            self,
            Self::Stream(StreamStrategy::TlsClientHelloCoalesce)
                | Self::TcpPipeline {
                    prepare: TcpPreparation::TlsClientHelloCoalesce,
                    ..
                }
        )
    }

    pub fn client_hello_record_version(self) -> Option<TlsRecordVersion> {
        match self {
            Self::Stream(StreamStrategy::TlsClientHelloRecordVersion(version))
            | Self::TcpPipeline {
                prepare: TcpPreparation::TlsClientHelloRecordVersion(version),
                ..
            } => Some(version),
            _ => self
                .tls_record_plan()
                .and_then(TlsRecordPlan::record_version),
        }
    }

    pub fn hostname_write_plan(self) -> Option<HostnameWritePlan> {
        match self {
            Self::Stream(StreamStrategy::TcpHostnameSplit(plan))
            | Self::TcpPipeline {
                write: TcpWritePlan::Hostname(plan),
                ..
            } => Some(plan),
            _ => None,
        }
    }

    pub fn client_hello_chunk(self) -> Option<NonZeroU16> {
        match self {
            Self::Stream(StreamStrategy::TcpClientHelloChunk(plan))
            | Self::TcpPipeline {
                write: TcpWritePlan::ClientHelloChunk(plan),
                ..
            } => Some(plan.chunk_bytes()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpHostCase {
    spelling: Option<[u8; 4]>,
    options: HttpHostOptions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HttpHostOptions {
    pub mix_domain_case: bool,
    pub trim_host_ows: bool,
    pub move_host_space_to_user_agent: bool,
    pub host_trailing_dot: bool,
    pub host_trailing_tab: bool,
    pub host_padding: Option<HttpHostPadding>,
}

impl HttpHostCase {
    pub fn with_host_options(spelling: Option<&str>, options: HttpHostOptions) -> Option<Self> {
        if options.trim_host_ows && options.move_host_space_to_user_agent {
            return None;
        }
        let spelling = match spelling {
            Some(name) if name.eq_ignore_ascii_case("host") => {
                Some(name.as_bytes().try_into().ok()?)
            }
            Some(_) => return None,
            None => None,
        };
        (spelling.is_some() || options != HttpHostOptions::default())
            .then_some(Self { spelling, options })
    }

    pub fn spelling(&self) -> Option<[u8; 4]> {
        self.spelling
    }

    pub fn mix_domain_case(&self) -> bool {
        self.options.mix_domain_case
    }

    pub fn trim_host_ows(&self) -> bool {
        self.options.trim_host_ows
    }

    pub fn move_host_space_to_user_agent(&self) -> bool {
        self.options.move_host_space_to_user_agent
    }

    pub fn host_padding(&self) -> Option<HttpHostPadding> {
        self.options.host_padding
    }

    pub fn host_trailing_tab(&self) -> bool {
        self.options.host_trailing_tab
    }

    pub fn host_trailing_dot(&self) -> bool {
        self.options.host_trailing_dot
    }
}

/// Byte length of the value of the optional HTTP X-Padding field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpHostPadding(NonZeroU16);

impl HttpHostPadding {
    pub const MIN_BYTES: u16 = NonZeroU16::MIN.get();
    pub const MAX_BYTES: u16 = 2048;

    pub fn new(bytes: u16) -> Option<Self> {
        NonZeroU16::new(bytes)
            .filter(|bytes| bytes.get() <= Self::MAX_BYTES)
            .map(Self)
    }

    pub fn bytes(self) -> u16 {
        self.0.get()
    }
}

#[cfg(test)]
mod tests;
