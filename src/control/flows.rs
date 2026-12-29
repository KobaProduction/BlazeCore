use crate::atomic::AtomicU64;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};

use blazecore_domain::anti_dpi::{TcpProtocol, TcpRejectReason};
use parking_lot::Mutex;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use super::connection_notes::{ConnectionNotes, MAX_FLOWS, Note};
use crate::address::{NetLocation, ResolvedLocation};

#[derive(Debug, Default)]
pub struct FlowCounters {
    upload: AtomicU64,
    download: AtomicU64,
    span: Option<Box<diagnostics::Span>>,
    subject: Option<Arc<crate::inbound_access::Accounting>>,
    traffic: Option<Arc<crate::traffic::Counters>>,
    udp_repeats: OnceLock<Box<Mutex<UdpRepeatCounts>>>,
    // A single write plan has at most eight boundaries per flow.
    tcp_write_reached: AtomicU8,
    tcp_write_skipped: AtomicU8,
}

impl FlowCounters {
    pub fn upload(&self, bytes: usize) {
        self.upload.fetch_add(bytes as u64, Ordering::Relaxed);
        if let Some(subject) = &self.subject {
            subject.upload(bytes);
        }
        if let Some(row) = &self.traffic {
            row.record(bytes, 0);
        }
        if let Some(span) = &self.span {
            span.transfer(bytes, 0);
        }
    }
    pub fn download(&self, bytes: usize) {
        self.download.fetch_add(bytes as u64, Ordering::Relaxed);
        if let Some(subject) = &self.subject {
            subject.download(bytes);
        }
        if let Some(row) = &self.traffic {
            row.record(0, bytes);
        }
        if let Some(span) = &self.span {
            span.transfer(0, bytes);
        }
    }
    pub fn totals(&self) -> (u64, u64) {
        (
            self.upload.load(Ordering::Relaxed),
            self.download.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn record_udp_repeat(&self, bytes: usize) {
        let mut counts = self
            .udp_repeats
            .get_or_init(|| Box::new(Mutex::new(UdpRepeatCounts::default())))
            .lock();
        counts.add(UdpRepeatCounts {
            datagrams: 1,
            payload_bytes: bytes as u64,
        });
    }

    pub(crate) fn record_tcp_write_boundary(&self) {
        self.tcp_write_reached.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_tcp_write_skipped(&self, count: u8) {
        self.tcp_write_skipped.store(count, Ordering::Release);
    }

    fn snapshot(&self) -> (u64, u64, UdpRepeatCounts, TcpWriteBoundaryCounts) {
        // The sender adds the accepted copy to upload before recording the
        // repeat. Read the synchronized repeat pair before loading upload.
        let repeats = self
            .udp_repeats
            .get()
            .map(|counts| *counts.lock())
            .unwrap_or_default();
        let (upload, download) = self.totals();
        // A successful half-close publishes the skips after the final write.
        let skipped = self.tcp_write_skipped.load(Ordering::Acquire);
        let reached = self.tcp_write_reached.load(Ordering::Relaxed);
        (
            upload,
            download,
            repeats,
            TcpWriteBoundaryCounts {
                reached: u64::from(reached),
                skipped: u64::from(skipped),
            },
        )
    }
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
struct TcpWriteBoundaryCounts {
    reached: u64,
    skipped: u64,
}

impl TcpWriteBoundaryCounts {
    fn is_empty(&self) -> bool {
        self.reached == 0 && self.skipped == 0
    }

    fn add(&mut self, counts: Self) {
        self.reached = self.reached.saturating_add(counts.reached);
        self.skipped = self.skipped.saturating_add(counts.skipped);
    }
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
struct UdpRepeatCounts {
    datagrams: u64,
    payload_bytes: u64,
}

impl UdpRepeatCounts {
    fn is_empty(&self) -> bool {
        self.datagrams == 0
    }

    fn add(&mut self, counts: Self) {
        self.datagrams = self.datagrams.saturating_add(counts.datagrams);
        self.payload_bytes = self.payload_bytes.saturating_add(counts.payload_bytes);
    }
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
struct AntiDpiRejectCounts {
    tcp_flows: u64,
    udp_destinations: u64,
    #[serde(skip_serializing_if = "TcpRejectCounts::is_empty")]
    tcp_reasons: TcpRejectCounts,
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
struct TcpRejectCounts {
    explicit_tls: u64,
    explicit_http: u64,
    unmatched: u64,
}

impl TcpRejectCounts {
    fn is_empty(&self) -> bool {
        self.explicit_tls == 0 && self.explicit_http == 0 && self.unmatched == 0
    }

    fn record(&mut self, reason: TcpRejectReason) {
        let count = match reason {
            TcpRejectReason::Explicit(TcpProtocol::Tls) => &mut self.explicit_tls,
            TcpRejectReason::Explicit(TcpProtocol::Http) => &mut self.explicit_http,
            TcpRejectReason::Unmatched => &mut self.unmatched,
        };
        *count = count.saturating_add(1);
    }
}

impl AntiDpiRejectCounts {
    fn is_empty(&self) -> bool {
        self.tcp_flows == 0 && self.udp_destinations == 0
    }
}

#[derive(Debug, Clone)]
pub struct FlowContext {
    pub registry: Arc<FlowRegistry>,
    pub generation: u64,
    pub inbound: String,
    pub scope: String,
    pub protocol: String,
}

#[derive(Debug, Default)]
pub struct FlowInfo {
    pub(crate) attempt: attempt::Attempt,
    pub(crate) route_input: Option<Box<crate::client_proxy_selector::PreparedDestination>>,
    pub(crate) policy_target: Option<String>,
    pub source: Option<std::net::SocketAddr>,
    pub original: Option<NetLocation>,
    pub restored_host: Option<String>,
    pub sniff_host: Option<String>,
    pub sniff_protocol: Option<crate::rules::Protocol>,
    pub fake_dns: bool,
    pub notes: Option<Arc<ConnectionNotes>>,
    pub(crate) auto_selection: Option<AutoSelection>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum AutoSelectionOutcome {
    Verified,
    Fallback,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct AutoSelection {
    #[serde(serialize_with = "serialize_profile_name")]
    pub(crate) profile: Arc<str>,
    pub(crate) outcome: AutoSelectionOutcome,
}

fn serialize_profile_name<S: serde::Serializer>(
    profile: &Arc<str>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(profile)
}

#[derive(Debug, Default, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowMetadata {
    pub network: String,
    #[serde(rename = "type")]
    pub protocol: String,
    #[serde(rename = "sourceIP")]
    pub source_ip: String,
    pub source_port: String,
    #[serde(rename = "destinationIP")]
    pub destination_ip: String,
    pub destination_port: String,
    pub host: String,
    pub sniff_host: String,
    pub sniff_protocol: String,
    pub dns_mode: String,
    pub inbound_name: String,
    pub process: String,
    pub process_path: String,
    pub remote_destination: String,
    pub blazecore_original_destination: String,
}

#[derive(Debug)]
pub struct FlowEntry {
    pub(crate) scope: String,
    pub(crate) policy: Option<(
        Box<crate::client_proxy_selector::PreparedDestination>,
        String,
    )>,
    pub id: String,
    pub generation: u64,
    pub start: String,
    pub metadata: FlowMetadata,
    pub chains: Vec<String>,
    pub rule_payload: String,
    pub counters: FlowCounters,
    pub cancel: CancellationToken,
    pub notes: Option<Arc<ConnectionNotes>>,
    auto_selection: Option<AutoSelection>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionSnapshot {
    pub id: String,
    pub start: String,
    pub metadata: FlowMetadata,
    pub chains: Vec<String>,
    pub provider_chains: Vec<String>,
    pub rule: &'static str,
    pub rule_payload: String,
    pub upload: u64,
    pub download: u64,
    pub blazecore_generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    blazecore_auto_selection: Option<AutoSelection>,
    #[serde(skip_serializing_if = "UdpRepeatCounts::is_empty")]
    blazecore_udp_repeats: UdpRepeatCounts,
    #[serde(skip_serializing_if = "TcpWriteBoundaryCounts::is_empty")]
    blazecore_tcp_write_boundaries: TcpWriteBoundaryCounts,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<Vec<Note>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionsSnapshot {
    #[serde(skip)]
    pub sequence: u64,
    pub upload_total: u64,
    pub download_total: u64,
    pub memory: u64,
    pub connections: Vec<ConnectionSnapshot>,
    #[serde(skip_serializing_if = "UdpRepeatCounts::is_empty")]
    blazecore_udp_repeats: UdpRepeatCounts,
    #[serde(skip_serializing_if = "TcpWriteBoundaryCounts::is_empty")]
    blazecore_tcp_write_boundaries: TcpWriteBoundaryCounts,
    #[serde(skip_serializing_if = "AntiDpiRejectCounts::is_empty")]
    blazecore_anti_dpi_rejects: AntiDpiRejectCounts,
}

#[derive(Debug, Default)]
struct RegistryState {
    snapshot_sequence: u64,
    entries: BTreeMap<String, Arc<FlowEntry>>,
    closed_upload: u64,
    closed_download: u64,
    closed_udp_repeats: UdpRepeatCounts,
    closed_tcp_write_boundaries: TcpWriteBoundaryCounts,
    anti_dpi_rejects: AntiDpiRejectCounts,
    anti_dpi_failures: u64,
}

#[derive(Debug, Default)]
pub struct FlowRegistry {
    pub(crate) traffic: OnceLock<Arc<crate::traffic::Registry>>,
    pub(crate) close_on_selection: bool,
    track_live_policy: bool,
    state: Mutex<RegistryState>,
    notes_slots: Option<Arc<tokio::sync::Semaphore>>,
}

#[derive(Debug)]
pub struct FlowGuard {
    pub(crate) bindings: Vec<super::selection::Binding>,
    registry: Arc<FlowRegistry>,
    pub entry: Arc<FlowEntry>,
}

pub(crate) mod attempt;
mod diagnostics;
mod registration;
mod retirement;
mod snapshot;

impl FlowRegistry {
    pub(crate) fn attach_traffic(&self, resources: &crate::resources::ResourceScope) {
        if self.close_on_selection {
            self.traffic
                .get_or_init(|| resources.inbound_access().traffic.clone());
        }
    }

    pub(crate) fn managed(connection_notes: bool) -> Self {
        Self {
            close_on_selection: true,
            ..Self::live_configuration(connection_notes)
        }
    }

    // Configuration can retire invalid paths without making manual selection disruptive.
    pub(crate) fn live_configuration(connection_notes: bool) -> Self {
        Self {
            track_live_policy: true,
            ..Self::new(connection_notes)
        }
    }

    pub fn new(connection_notes: bool) -> Self {
        Self {
            notes_slots: connection_notes.then(|| Arc::new(tokio::sync::Semaphore::new(MAX_FLOWS))),
            ..Default::default()
        }
    }

    pub fn notes_enabled(&self) -> bool {
        self.notes_slots.is_some()
    }

    pub fn start_notes(&self) -> Option<Arc<ConnectionNotes>> {
        let permit = self
            .notes_slots
            .as_ref()?
            .clone()
            .try_acquire_owned()
            .ok()?;
        Some(Arc::new(ConnectionNotes::new(permit)))
    }

    pub fn cancel(&self, id: &str) {
        let entry = self.state.lock().entries.get(id).cloned();
        if let Some(entry) = entry {
            entry.cancel.cancel();
        }
    }

    pub fn cancel_all(&self) {
        let entries: Vec<_> = self.state.lock().entries.values().cloned().collect();
        for entry in entries {
            entry.cancel.cancel();
        }
    }

    pub(crate) fn record_required_failure(&self) {
        let mut state = self.state.lock();
        state.anti_dpi_failures = state.anti_dpi_failures.saturating_add(1);
    }

    pub(crate) fn anti_dpi_failures(&self) -> u64 {
        self.state.lock().anti_dpi_failures
    }

    pub(crate) fn record_anti_dpi_tcp_reject(&self, reason: TcpRejectReason) {
        let mut state = self.state.lock();
        let counts = &mut state.anti_dpi_rejects;
        counts.tcp_flows = counts.tcp_flows.saturating_add(1);
        counts.tcp_reasons.record(reason);
    }

    pub(crate) fn record_anti_dpi_udp_reject(&self) {
        let mut state = self.state.lock();
        let count = &mut state.anti_dpi_rejects.udp_destinations;
        *count = count.saturating_add(1);
    }
}

impl Drop for FlowGuard {
    fn drop(&mut self) {
        if let Some(span) = &self.entry.counters.span {
            span.close(&self.entry);
        }
        let mut state = self.registry.state.lock();
        if state.entries.remove(&self.entry.id).is_some() {
            if let Some(row) = &self.entry.counters.traffic {
                row.disconnect();
            }
            let (upload, download, repeats, boundaries) = self.entry.counters.snapshot();
            state.closed_upload += upload;
            state.closed_download += download;
            state.closed_udp_repeats.add(repeats);
            state.closed_tcp_write_boundaries.add(boundaries);
        }
    }
}

#[cfg(test)]
pub(crate) fn test_guard() -> FlowGuard {
    FlowContext {
        registry: Arc::new(FlowRegistry::default()),
        generation: 1,
        inbound: "test".into(),
        scope: "root".into(),
        protocol: "Socks5".into(),
    }
    .register(
        "tcp",
        &NetLocation::from_str("test.example:443", None)
            .unwrap()
            .into(),
        vec!["DIRECT".into()],
        "all",
        FlowInfo::default(),
    )
}

#[cfg(test)]
mod tests;
