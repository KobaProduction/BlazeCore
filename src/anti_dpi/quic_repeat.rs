use std::io;
use std::pin::Pin;
use std::sync::Weak;
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use tokio::io::ReadBuf;
use tokio::time::{Instant, Sleep, sleep_until};

use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
    AsyncWriteMessage,
};
use crate::control::flows::FlowRegistry;
use crate::sniff::udp::{
    RepeatInitial, RepeatProgress, RetryHint, RetryOriginal, VersionNegotiationHint,
    discord_ip_discovery_request, dtls_repeat_eligibility, quic_initial_envelope,
    stun_repeat_eligibility, version_negotiation_envelope, wireguard_control, wireguard_initiation,
};

use super::dtls_flight_repeat::DtlsFlightRepeat;
use super::one_shot_repeat::{one_shot_eligibility, one_shot_limits};
use super::paced_repeat::PacedRepeats;
use super::quic_reorder::QuicInitialReorder;
use super::{InitialProtocol, NoteEvent, note_udp, send_udp_repeats};
use blazecore_domain::anti_dpi::{
    DatagramStrategy, DtlsRepeatBudget, ProtocolBranch, QuicReorderBudget, QuicRepeatBudget,
    UdpProtocolProfiles, UnmatchedProtocol,
};

enum RepeatWindow {
    // Only a tracked strict map observes rejection while classification is pending.
    First(Option<Weak<FlowRegistry>>),
    Open {
        expiry: Pin<Box<Sleep>>,
        remaining: u8,
        flight: Flight,
    },
    Closed,
    FirstWriteFailed,
}

mod flight;
mod mapping;
use flight::Flight;
#[cfg(test)]
use flight::{RepeatRetryOriginal, RetryFlight};
use mapping::mapped_strategy;
pub(crate) use mapping::{UdpFirstProtocol, reject_buffered_udp};

mod window;

pub(crate) struct QuicInitialRepeat {
    // Absent after a strict unmatched decision. The logical destination remains live.
    inner: Option<Box<dyn AsyncMessageStream>>,
    window: RepeatWindow,
    remaining_repeat_payload_bytes: Option<u32>,
    strategy: DatagramStrategy,
    protocols: Option<UdpProtocolProfiles>,
    initial_reader: Option<Waker>,
    paced: Option<Box<PacedRepeats>>,
    pacing_closed: bool,
}

impl QuicInitialRepeat {
    pub(crate) fn new(inner: Box<dyn AsyncMessageStream>, budget: QuicRepeatBudget) -> Self {
        Self::for_strategy(inner, DatagramStrategy::QuicInitialRepeat(budget))
    }

    pub(super) fn with_discord(
        inner: Box<dyn AsyncMessageStream>,
        budget: QuicRepeatBudget,
    ) -> Self {
        Self::for_strategy(inner, DatagramStrategy::UdpInitialRepeat(budget))
    }

    pub(super) fn with_protocols(
        inner: Box<dyn AsyncMessageStream>,
        protocols: UdpProtocolProfiles,
        rejects: Option<Weak<FlowRegistry>>,
    ) -> Self {
        let strategy = mapped_strategy(protocols);
        Self {
            inner: Some(inner),
            window: RepeatWindow::First(rejects),
            remaining_repeat_payload_bytes: None,
            strategy,
            protocols: Some(protocols),
            initial_reader: None,
            paced: None,
            pacing_closed: false,
        }
    }

    pub(super) fn for_strategy(
        inner: Box<dyn AsyncMessageStream>,
        strategy: DatagramStrategy,
    ) -> Self {
        let repeat = Self {
            inner: Some(inner),
            window: RepeatWindow::First(None),
            remaining_repeat_payload_bytes: None,
            strategy,
            protocols: None,
            initial_reader: None,
            paced: PacedRepeats::for_strategy(strategy),
            pacing_closed: false,
        };
        repeat.note(NoteEvent::Selected);
        repeat
    }

    fn note(&self, event: NoteEvent) {
        if let Some(inner) = &self.inner {
            note_udp(&**inner, self.strategy, event);
        }
    }

    fn poll_expiry(&mut self, cx: &mut Context<'_>) {
        if let RepeatWindow::Open { expiry, .. } = &mut self.window
            && expired(expiry, cx)
        {
            self.window = RepeatWindow::Closed;
        }
    }

    fn repeat_one_shot_if_first(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        accepted_at: Option<Instant>,
    ) -> bool {
        if !matches!(self.window, RepeatWindow::First(_)) {
            return false;
        }
        let eligible = if matches!(self.strategy, DatagramStrategy::UdpInitialRepeat(_))
            && discord_ip_discovery_request(bytes)
        {
            self.note(NoteEvent::Classified(InitialProtocol::Discord));
            true
        } else if let Some(eligible) = one_shot_eligibility(self.strategy, bytes) {
            eligible
        } else {
            return false;
        };
        self.window = RepeatWindow::Closed;
        self.emit_one_shot(cx, bytes, accepted_at, eligible);
        true
    }

    fn observe_reply(&mut self, bytes: &[u8]) {
        if let RepeatWindow::Open { flight, .. } = &mut self.window
            && !flight.observe_reply(bytes)
        {
            self.window = RepeatWindow::Closed;
        }
    }

    fn poll_original_write(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        always_stamp: bool,
    ) -> Poll<io::Result<Option<Instant>>> {
        let Some(inner) = &mut self.inner else {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        };
        let result = Pin::new(inner).poll_write_message(cx, bytes);
        let accepted_at = (matches!(result, Poll::Ready(Ok(())))
            && (always_stamp || self.paced.is_some()))
        .then(Instant::now);
        if let Some(paced) = &mut self.paced {
            paced.original_polled(&result);
        }
        result.map(|result| result.map(|()| accepted_at))
    }

    fn emit_copies(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        accepted_at: Option<Instant>,
        deadline: Option<Instant>,
    ) {
        if let Some(paced) = &mut self.paced {
            if let Some(accepted_at) = accepted_at {
                // Composite Discovery uses a fixed lifetime. QUIC and
                // standalone paced profiles pass their own deadlines.
                let deadline = deadline.unwrap_or_else(|| {
                    accepted_at
                        + Duration::from_millis(u64::from(QuicRepeatBudget::MAX_REPEAT_WINDOW_MS))
                });
                if let Some(event) = paced.enqueue(
                    bytes,
                    self.strategy.repeat_copies().get(),
                    accepted_at,
                    deadline,
                ) {
                    self.note(event);
                }
            }
        } else if !self.pacing_closed || self.strategy.repeat_delay().is_none() {
            self.send_copies(cx, bytes, deadline);
        }
    }

    fn emit_one_shot(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        accepted_at: Option<Instant>,
        eligible: bool,
    ) {
        if !eligible {
            self.note(NoteEvent::Skipped);
            return;
        }
        let Some(budget) = self.strategy.one_shot_budget() else {
            self.emit_copies(cx, bytes, accepted_at, None);
            return;
        };
        let limits = one_shot_limits(budget, accepted_at);
        self.emit_limited(cx, bytes, accepted_at, limits);
    }
    fn emit_limited(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        accepted_at: Option<Instant>,
        (deadline, mut remaining): (Option<Instant>, Option<u32>),
    ) {
        if self.paced.is_some() {
            if remaining.is_some_and(|remaining| bytes.len() > remaining as usize) {
                self.note(NoteEvent::Repeat(super::RepeatStatus::PayloadBudget));
                return;
            }
            self.remaining_repeat_payload_bytes = remaining;
            self.emit_copies(cx, bytes, accepted_at, deadline);
        } else if (!self.pacing_closed || self.strategy.repeat_delay().is_none())
            && let Some(inner) = &mut self.inner
        {
            send_udp_repeats(
                &mut **inner,
                self.strategy,
                cx,
                bytes,
                deadline,
                remaining.as_mut(),
            );
        }
    }

    fn enable_selected_pacing(&mut self) {
        if !self.pacing_closed {
            self.paced = PacedRepeats::for_strategy(self.strategy);
        }
    }

    fn poll_paced_copies(&mut self, cx: &mut Context<'_>) {
        if let (Some(inner), Some(paced)) = (&mut self.inner, &mut self.paced) {
            paced.poll_one(
                &mut **inner,
                self.strategy,
                self.remaining_repeat_payload_bytes.as_mut(),
                cx,
            );
        }
    }

    fn close_pacing(&mut self) {
        self.pacing_closed = true;
        if let Some(paced) = &mut self.paced {
            paced.close();
        }
    }

    fn send_copies(&mut self, cx: &mut Context<'_>, bytes: &[u8], deadline: Option<Instant>) {
        if let Some(inner) = &mut self.inner {
            let remaining_bytes = deadline.and(self.remaining_repeat_payload_bytes.as_mut());
            send_udp_repeats(
                &mut **inner,
                self.strategy,
                cx,
                bytes,
                deadline,
                remaining_bytes,
            );
        }
    }
    fn poll_native(
        &mut self,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.poll_expiry(cx);
        let paced = self.paced.is_some();
        let Some(inner) = &mut self.inner else {
            if matches!(self.window, RepeatWindow::FirstWriteFailed) {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            return Poll::Pending;
        };
        let before = buffer.filled().len();
        let read = Pin::new(&mut *inner).poll_read_message(cx, buffer);
        let eof = matches!(read, Poll::Ready(Ok(())))
            && paced
            && buffer.filled().len() == before
            && inner.read_message_eof_on_empty();
        self.native_result(cx, read, eof, &buffer.filled()[before..])
    }
    fn native_result(
        &mut self,
        cx: &mut Context<'_>,
        read: Poll<io::Result<()>>,
        eof: bool,
        bytes: &[u8],
    ) -> Poll<io::Result<()>> {
        match read {
            Poll::Pending => {
                self.poll_paced_copies(cx);
                return Poll::Pending;
            }
            Poll::Ready(Err(error)) => {
                self.close_pacing();
                return Poll::Ready(Err(error));
            }
            Poll::Ready(Ok(())) => {}
        }
        if eof {
            self.close_pacing();
        } else if let Some(paced) = &mut self.paced {
            paced.cancel_copies();
        }
        self.observe_reply(bytes);
        Poll::Ready(Ok(()))
    }
}

fn expired(expiry: &mut Pin<Box<Sleep>>, cx: &mut Context<'_>) -> bool {
    Instant::now() >= expiry.deadline() || expiry.as_mut().poll(cx).is_ready()
}

impl AsyncWriteMessage for QuicInitialRepeat {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<()>> {
        if let Some(protocols) = self.protocols {
            return self.poll_mapped_first(cx, bytes, protocols);
        }
        if self.inner.is_none() {
            return if matches!(self.window, RepeatWindow::FirstWriteFailed) {
                Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
            } else {
                Poll::Ready(Ok(()))
            };
        }
        self.poll_expiry(cx);
        let accepted_at = ready!(self.poll_original_write(cx, bytes, false))?;
        if !self.repeat_one_shot_if_first(cx, bytes, accepted_at)
            && let Some(deadline) = self.observe_sent(cx, bytes, accepted_at)
        {
            self.emit_copies(cx, bytes, accepted_at, Some(deadline));
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncReadMessage for QuicInitialRepeat {
    fn read_message_eof_on_empty(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.read_message_eof_on_empty())
    }

    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.protocols.is_some() {
            match &mut self.initial_reader {
                Some(reader) => reader.clone_from(cx.waker()),
                None => self.initial_reader = Some(cx.waker().clone()),
            }
            return Poll::Pending;
        }
        self.poll_native(cx, buffer)
    }
}

impl AsyncFlushMessage for QuicInitialRepeat {
    fn poll_flush_message(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            Some(inner) => Pin::new(inner).poll_flush_message(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncShutdownMessage for QuicInitialRepeat {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.close_pacing();
        match &mut self.inner {
            Some(inner) => Pin::new(inner).poll_shutdown_message(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncPing for QuicInitialRepeat {
    fn supports_ping(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.supports_ping())
    }

    fn poll_write_ping(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        match &mut self.inner {
            Some(inner) => Pin::new(inner).poll_write_ping(cx),
            None => Poll::Ready(Ok(false)),
        }
    }
}

impl AsyncMessageStream for QuicInitialRepeat {
    fn flow(&self) -> Option<&std::sync::Arc<crate::control::flows::FlowEntry>> {
        self.inner.as_ref().and_then(|inner| inner.flow())
    }

    fn waiting_for_next_datagram(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|inner| inner.waiting_for_next_datagram())
    }
}

#[cfg(test)]
mod tests;
