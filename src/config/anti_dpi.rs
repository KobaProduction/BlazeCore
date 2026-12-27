use std::{
    collections::BTreeMap,
    io,
    num::{NonZeroU8, NonZeroU16},
};

use blazecore_domain::anti_dpi::{
    AbsoluteWritePlan, ClientHelloChunkPlan, DatagramStrategy, DnsLabelBoundary, DnsLabelIndex,
    DtlsRepeatBudget, HostnameMarker, HostnameSplitPoint, HostnameWritePlan, HttpHostCase,
    HttpHostOptions, HttpHostPadding, InterWriteDelay, MAX_INTER_WRITE_DELAY_MS,
    OneShotRepeatBudget, ProfileStrategies, ProtocolBranch, QuicReorderBudget, QuicRepeatBudget,
    QuicUdpProfile, RepeatCopies, RepeatDelay, RepeatPayloadLimit, Strategy, StreamStrategy,
    TLS_EXTENSION_MARKER_PREFIX, TcpPreparation, TcpProfileDecision, TcpProtocol, TcpWritePlan,
    TlsRecordBoundaries, TlsRecordPlan, TlsRecordVersion, UdpProfiles, UdpProtocolProfiles,
    UnmatchedProtocol, WriteBoundaries,
};
use serde::{Deserialize, Serialize};

use super::ResolvedClientChain;
use crate::option_util::NoneOrSome;
use crate::rules::{Network, Predicate, Protocol, Traffic};

pub(crate) const UDP_REPEAT_HOP_LIMIT_AVAILABLE: bool = cfg!(any(target_os = "linux", windows));

mod binding;
mod datagram;
mod eligibility;
mod stream;
#[cfg(test)]
mod tests;

pub use binding::AntiDpiProfileRef;
pub(crate) use binding::ProfileBinding;
pub use datagram::*;
pub use stream::*;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "strategy", rename_all = "snake_case", deny_unknown_fields)]
pub enum AntiDpiProfileConfig {
    TlsRecordSplit(TlsRecordSplitConfig),
    TlsClientHelloCoalesce {},
    TlsClientHelloRecordVersion(TlsClientHelloRecordVersionConfig),
    QuicInitialRepeat(QuicRepeatConfig),
    QuicInitialReorder(QuicReorderConfig),
    DiscordDiscoveryRepeat(OneShotRepeatConfig),
    DtlsClientHelloRepeat(DtlsRepeatConfig),
    StunBindingRepeat(OneShotRepeatConfig),
    UdpInitialRepeat(QuicRepeatConfig),
    WireguardInitiationRepeat(OneShotRepeatConfig),
    TcpWriteSplit(TcpWriteSplitConfig),
    TcpHostnameSplit(TcpHostnameSplitConfig),
    TcpClientHelloChunk(TcpClientHelloChunkConfig),
    HttpHostCase(HttpHostCaseConfig),
    TcpPipeline {
        prepare: TcpPreparationConfig,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tcp_write_split: Option<TcpWriteSplitConfig>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tcp_hostname_split: Option<TcpHostnameSplitConfig>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tcp_client_hello_chunk: Option<TcpClientHelloChunkConfig>,
    },
}
fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

impl AntiDpiProfileConfig {
    pub(super) fn to_strategy(&self) -> io::Result<Strategy> {
        use DatagramStrategy as Udp;
        let datagram = match self {
            Self::TcpPipeline { .. } => return self.pipeline(),
            Self::QuicInitialRepeat(config) => Udp::QuicInitialRepeat(config.budget()?),
            Self::QuicInitialReorder(config) => Udp::QuicInitialReorder(config.budget()?),
            Self::DiscordDiscoveryRepeat(config) => Udp::DiscordDiscoveryRepeat(config.budget()?),
            Self::DtlsClientHelloRepeat(config) => Udp::DtlsClientHelloRepeat(config.budget()?),
            Self::StunBindingRepeat(config) => Udp::StunBindingRepeat(config.budget()?),
            Self::UdpInitialRepeat(config) => Udp::UdpInitialRepeat(config.budget()?),
            Self::WireguardInitiationRepeat(config) => {
                Udp::WireguardInitiationRepeat(config.budget()?)
            }
            _ => return self.tcp_strategy(),
        };
        Ok(Strategy::Datagram(datagram))
    }
    fn tcp_strategy(&self) -> io::Result<Strategy> {
        use StreamStrategy as Tcp;
        let stream = match self {
            Self::TlsRecordSplit(config) => Tcp::TlsRecordSplit(config.plan()?),
            Self::TlsClientHelloCoalesce {} => Tcp::TlsClientHelloCoalesce,
            Self::TlsClientHelloRecordVersion(config) => {
                Tcp::TlsClientHelloRecordVersion(config.version())
            }
            Self::TcpWriteSplit(config) => Tcp::TcpWriteSplit(config.plan()?),
            Self::TcpHostnameSplit(config) => Tcp::TcpHostnameSplit(config.plan()?),
            Self::TcpClientHelloChunk(config) => Tcp::TcpClientHelloChunk(config.plan()?),
            Self::HttpHostCase(config) => return config.settings().map(Strategy::HttpHostCase),
            _ => unreachable!("expected a standalone TCP strategy"),
        };
        Ok(Strategy::Stream(stream))
    }
    fn pipeline(&self) -> io::Result<Strategy> {
        let Self::TcpPipeline {
            prepare,
            tcp_write_split,
            tcp_hostname_split,
            tcp_client_hello_chunk,
        } = self
        else {
            unreachable!("expected a TCP pipeline")
        };
        let prepare = prepare.settings()?;
        let write = write_plan(
            tcp_write_split.as_ref(),
            tcp_hostname_split.as_ref(),
            tcp_client_hello_chunk.as_ref(),
        )?;
        Ok(Strategy::TcpPipeline { prepare, write })
    }
}
fn write_plan(
    tcp_write_split: Option<&TcpWriteSplitConfig>,
    tcp_hostname_split: Option<&TcpHostnameSplitConfig>,
    tcp_client_hello_chunk: Option<&TcpClientHelloChunkConfig>,
) -> io::Result<TcpWritePlan> {
    let write = match (tcp_write_split, tcp_hostname_split, tcp_client_hello_chunk) {
        (Some(config), None, None) => TcpWritePlan::Absolute(config.plan()?),
        (None, Some(config), None) => TcpWritePlan::Hostname(config.plan()?),
        (None, None, Some(config)) => TcpWritePlan::ClientHelloChunk(config.plan()?),
        _ => {
            return Err(super::composition::invalid(
                "tcp_pipeline requires exactly one write step: tcp_write_split, tcp_hostname_split, or tcp_client_hello_chunk",
            ));
        }
    };
    Ok(write)
}
pub(super) const TCP_REJECT_BEFORE_DIAL_REQUIRES: &str =
    "tcp_reject_before_dial requires a TCP anti_dpi protocol map that can reject";

pub(super) fn write_strategy_kind(strategy: Strategy) -> Option<&'static str> {
    match strategy {
        Strategy::Stream(StreamStrategy::TcpHostnameSplit(_))
        | Strategy::TcpPipeline {
            write: TcpWritePlan::Hostname(_),
            ..
        } => Some("tcp_hostname_split"),
        Strategy::Stream(StreamStrategy::TcpWriteSplit(_))
        | Strategy::TcpPipeline {
            write: TcpWritePlan::Absolute(_),
            ..
        } => Some("tcp_write_split"),
        Strategy::Stream(StreamStrategy::TcpClientHelloChunk(_))
        | Strategy::TcpPipeline {
            write: TcpWritePlan::ClientHelloChunk(_),
            ..
        } => Some("tcp_client_hello_chunk"),
        _ => None,
    }
}

pub(super) fn resolve_profile(
    profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    name: &str,
) -> io::Result<Strategy> {
    let profile = profiles
        .get(name)
        .filter(|_| !name.trim().is_empty())
        .ok_or_else(|| {
            super::composition::invalid(format!("unknown anti_dpi profile: {name:?}"))
        })?;
    profile.to_strategy()
}
