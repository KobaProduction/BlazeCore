use std::fmt;
use std::io;
use std::num::{NonZeroU16, NonZeroU32};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use blazecore_domain::anti_dpi::{
    DatagramStrategy, HostnameMarker, HostnameWritePlan, HttpHostCase, MAX_SPLIT_BOUNDARIES,
    Strategy, TlsHelloFields, TlsRecordBoundaries, TlsRecordPlan, WriteBoundaries,
};

use crate::async_stream::AsyncMessageStream;
use crate::control::connection_notes::{ConnectionNotes, Phase};
use crate::control::flows::FlowRegistry;
use crate::sniff::{
    ClientHelloSni, HandshakeRecordPosition, HttpHeadFields, TLS_RECORD_HEADER,
    TlsDnsLabelPositions, TlsExtensionPositions, ValidatedTls, client_hello_end,
    client_hello_layout, client_hello_record_cuts, coalesce_client_hello, handshake_record_at,
    handshake_wire_offset, rewrite_client_hello_record_version,
};

mod dtls_flight_repeat;
mod one_shot_repeat;
mod paced_repeat;
mod quic_reorder;
mod quic_repeat;
mod required_udp;
pub(crate) use required_udp::wrap_required_udp;
mod tcp;
mod tls_record;

pub(crate) use quic_repeat::{UdpFirstProtocol, reject_buffered_udp};
pub(crate) use tcp::wrap_tcp;
use tls_record::{FIRST_RECORD_PREFIX, first_record_cuts};

pub(crate) struct TcpPrefix<'a> {
    pub bytes: &'a mut Vec<u8>,
    pub http_head_fields: Option<HttpHeadFields>,
    pub tls: Option<ValidatedTls>,
    pub protocol: Option<blazecore_domain::anti_dpi::TcpProtocol>,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct PreparedSplits {
    tls_records: Option<TlsRecordBoundaries>,
    write: Option<WriteBoundaries>,
    preparation: PreparationStatus,
}

impl PreparedSplits {
    pub(crate) fn applies_to_client_hello(self, strategy: Strategy, bytes: usize) -> bool {
        let writes = match strategy {
            Strategy::Stream(blazecore_domain::anti_dpi::StreamStrategy::TcpWriteSplit(plan))
            | Strategy::TcpPipeline {
                write: blazecore_domain::anti_dpi::TcpWritePlan::Absolute(plan),
                ..
            } => Some(plan.boundaries()),
            _ => self.write,
        };
        matches!(self.preparation, PreparationStatus::Prepared)
            || writes.is_some_and(|plan| {
                plan.offsets()
                    .iter()
                    .any(|offset| (*offset as usize) < bytes)
            })
    }
}

pub(crate) fn prepare_auto_tcp(
    strategy: Strategy,
    prefix: TcpPrefix<'_>,
) -> io::Result<PreparedSplits> {
    if prefix.tls.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "anti_dpi_auto requires a validated TLS ClientHello",
        ));
    }
    let bytes = &mut *prefix.bytes;
    let prepared = prepare_tcp_splits(strategy, Some(TcpPrefix { bytes, ..prefix }), true);
    if !prepared.applies_to_client_hello(strategy, bytes.len()) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "profile does not apply to the TLS ClientHello",
        ));
    }
    Ok(prepared)
}

#[derive(Clone, Copy, Default)]
enum PreparationStatus {
    #[default]
    NotApplicable,
    Deferred,
    Prepared,
}

enum NoteEvent {
    Selected,
    Prepared(Option<usize>),
    Skipped,
    WriteBoundary(usize),
    WriteSkipped(usize),
    Classified(InitialProtocol),
    Repeat(RepeatStatus),
    InitialPairReordered,
    InitialFlightReordered(u8),
}

enum InitialProtocol {
    Discord,
    Quic,
}

impl fmt::Display for NoteEvent {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Selected => out.write_str("selected"),
            Self::Prepared(None) => out.write_str("prepared"),
            Self::Prepared(Some(count)) => write!(out, "prepared write_boundaries={count}"),
            Self::Skipped => out.write_str("skipped reason=not_applicable"),
            Self::WriteBoundary(ordinal) => write!(out, "write_boundary reached={ordinal}"),
            Self::WriteSkipped(remaining) => write!(
                out,
                "write_skipped reason=stream_ended remaining_boundaries={remaining}"
            ),
            Self::Classified(protocol) => write!(out, "classified protocol={protocol}"),
            Self::Repeat(result) => result.fmt(out),
            Self::InitialPairReordered => out.write_str("initial_pair_reordered"),
            Self::InitialFlightReordered(count) => {
                write!(out, "initial_flight_reordered datagrams={count}")
            }
        }
    }
}

impl fmt::Display for InitialProtocol {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Discord => "discord",
            Self::Quic => "quic",
        })
    }
}
enum RepeatStatus {
    Sent,
    Failed,
    Expired,
    Busy,
    PayloadBudget,
}
impl fmt::Display for RepeatStatus {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sent => out.write_str("repeat_sent"),
            Self::Failed => out.write_str("repeat_failed"),
            Self::Expired => out.write_str("repeat_skipped reason=deadline"),
            Self::Busy => out.write_str("repeat_skipped reason=socket_busy"),
            Self::PayloadBudget => out.write_str("repeat_skipped reason=payload_budget"),
        }
    }
}

fn note(notes: &ConnectionNotes, strategy: &'static str, event: NoteEvent) {
    notes.event(
        Phase::Setup,
        format_args!("anti_dpi strategy={strategy} event={event}"),
    );
}

pub(crate) fn strategy_kind(strategy: Strategy) -> &'static str {
    strategy.kind().as_str()
}

pub(crate) fn wrap_udp(
    stream: Box<dyn AsyncMessageStream>,
    strategy: Option<blazecore_domain::anti_dpi::UdpProfiles>,
    registry: Option<&Arc<FlowRegistry>>,
) -> Box<dyn AsyncMessageStream> {
    use blazecore_domain::anti_dpi::UdpProfiles::{ByProtocol, Fixed};

    match strategy {
        Some(Fixed(strategy)) => wrap_fixed(stream, strategy),
        Some(ByProtocol(protocols)) => {
            let rejects = registry
                .filter(|_| protocols.can_reject())
                .map(Arc::downgrade);
            Box::new(quic_repeat::QuicInitialRepeat::with_protocols(
                stream, protocols, rejects,
            ))
        }
        None => stream,
    }
}
fn wrap_fixed(
    stream: Box<dyn AsyncMessageStream>,
    strategy: DatagramStrategy,
) -> Box<dyn AsyncMessageStream> {
    match strategy {
        DatagramStrategy::QuicInitialRepeat(budget) => {
            Box::new(quic_repeat::QuicInitialRepeat::new(stream, budget))
        }
        DatagramStrategy::QuicInitialReorder(budget) => {
            Box::new(quic_reorder::QuicInitialReorder::new(stream, budget))
        }
        DatagramStrategy::DtlsClientHelloRepeat(budget) if budget.tracks_flight() => Box::new(
            dtls_flight_repeat::DtlsFlightRepeat::new(stream, budget, false),
        ),
        DatagramStrategy::UdpInitialRepeat(budget) => {
            Box::new(quic_repeat::QuicInitialRepeat::with_discord(stream, budget))
        }
        _ => wrap_one_shot(stream, strategy),
    }
}
fn wrap_one_shot(
    stream: Box<dyn AsyncMessageStream>,
    strategy: DatagramStrategy,
) -> Box<dyn AsyncMessageStream> {
    if strategy.repeat_delay().is_some() {
        Box::new(quic_repeat::QuicInitialRepeat::for_strategy(
            stream, strategy,
        ))
    } else {
        Box::new(one_shot_repeat::OneShotRepeat::new(stream, strategy))
    }
}

fn note_udp(stream: &dyn AsyncMessageStream, strategy: DatagramStrategy, event: NoteEvent) {
    if matches!(
        event,
        NoteEvent::Repeat(RepeatStatus::Sent)
            | NoteEvent::InitialPairReordered
            | NoteEvent::InitialFlightReordered(_)
    ) {
        stream.record_udp_profile_effect();
    }
    if let Some(notes) = stream.flow().and_then(|flow| flow.notes.as_deref()) {
        note(notes, strategy_kind(Strategy::Datagram(strategy)), event);
    }
}

fn send_udp_repeats(
    stream: &mut dyn AsyncMessageStream,
    strategy: DatagramStrategy,
    cx: &mut Context<'_>,
    bytes: &[u8],
    deadline: Option<tokio::time::Instant>,
    mut remaining_bytes: Option<&mut u32>,
) {
    for _ in 0..strategy.repeat_copies().get() {
        if let Some(reason) = repeat_limit(deadline, remaining_bytes.as_deref(), bytes.len()) {
            note_udp(stream, strategy, NoteEvent::Repeat(reason));
            break;
        }
        if !send_udp_repeat(stream, strategy, cx, bytes) {
            break;
        }
        if let Some(remaining) = remaining_bytes.as_deref_mut() {
            *remaining -= bytes.len() as u32;
        }
    }
}

fn repeat_limit(
    deadline: Option<tokio::time::Instant>,
    remaining: Option<&u32>,
    len: usize,
) -> Option<RepeatStatus> {
    if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
        return Some(RepeatStatus::Expired);
    }
    remaining
        .is_some_and(|&n| len > n as usize)
        .then_some(RepeatStatus::PayloadBudget)
}

fn send_udp_repeat(
    stream: &mut dyn AsyncMessageStream,
    strategy: DatagramStrategy,
    cx: &mut Context<'_>,
    bytes: &[u8],
) -> bool {
    // The original was accepted. An optional copy gets one attempt and
    // never becomes work that the caller must flush before moving on.
    let writer = Pin::new(&mut *stream);
    let result = match strategy.repeat_hop_limit() {
        Some(hop_limit) => writer.poll_udp_copy_with_hop_limit(cx, bytes, hop_limit),
        None => writer.poll_write_message(cx, bytes),
    };
    let event = repeat_result(stream, strategy, bytes.len(), result);
    let sent = matches!(event, RepeatStatus::Sent);
    note_udp(stream, strategy, NoteEvent::Repeat(event));
    sent
}
fn repeat_result(
    stream: &dyn AsyncMessageStream,
    strategy: DatagramStrategy,
    len: usize,
    result: Poll<io::Result<()>>,
) -> RepeatStatus {
    match result {
        Poll::Ready(Ok(())) => {
            if let Some(flow) = stream.flow() {
                flow.counters.record_udp_repeat(len);
            }
            RepeatStatus::Sent
        }
        Poll::Ready(Err(error)) => {
            log::debug!(
                "{} repeat failed: {error}",
                strategy_kind(Strategy::Datagram(strategy))
            );
            RepeatStatus::Failed
        }
        Poll::Pending => RepeatStatus::Busy,
    }
}

mod prepare;
pub(crate) use prepare::prepare_tcp_splits;
#[cfg(test)]
use prepare::{TlsSplitPoints, resolve_hostname_write, rewrite_http_host};

#[cfg(test)]
mod tests;
