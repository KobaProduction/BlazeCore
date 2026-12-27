use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use aws_lc_rs::digest::{SHA256, digest};
use blazecore_domain::anti_dpi::{DatagramStrategy, DtlsRepeatBudget, RepeatPayloadLimit};
use tokio::io::ReadBuf;
use tokio::time::{Instant, Sleep, sleep_until};

use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
    AsyncWriteMessage, terminal_datagram_write,
};
use crate::sniff::udp::{
    DtlsClientHelloFlight, DtlsClientHelloProgress, DtlsClientHelloStart, DtlsCookieChallenge,
    DtlsCookieCheck, DtlsHelloVerify, DtlsIdentity, dtls_cold_records,
};

use super::paced_repeat::PacedRepeats;
use super::{NoteEvent, note_udp, send_udp_repeats};

enum State {
    First,
    Collecting(Flight),
    AwaitVerify(Box<ColdEvidence>),
    AwaitCookie(CookieWatch),
    AfterCookie(DtlsCookieChallenge),
    Done,
    Failed,
}

struct Original {
    payload: Box<[u8]>,
    accepted_at: Instant,
}

struct Flight {
    hello: DtlsClientHelloFlight,
    originals: Vec<Original>,
    cookie: Option<CookieWatch>,
}

impl Flight {
    fn retain(&mut self, payload: &[u8], accepted_at: Instant) {
        self.originals.push(Original {
            payload: payload.into(),
            accepted_at,
        });
    }
}

struct ColdRecord {
    number: u64,
    digest: DtlsIdentity,
}

struct ColdEvidence {
    identity: DtlsIdentity,
    records: Vec<ColdRecord>,
    floor: u64,
}

impl ColdEvidence {
    fn new<'a>(identity: DtlsIdentity, originals: impl IntoIterator<Item = &'a [u8]>) -> Self {
        let records: Vec<_> = originals
            .into_iter()
            .flat_map(|bytes| dtls_cold_records(bytes).expect("validated cold ClientHello"))
            .map(|record| ColdRecord {
                number: record.number,
                digest: record_digest(record.bytes),
            })
            .collect();
        let floor = records
            .iter()
            .map(|record| record.number)
            .max()
            .expect("accepted cold records");
        Self {
            identity,
            records,
            floor,
        }
    }

    fn contains(&self, number: u64) -> bool {
        self.records.iter().any(|record| record.number == number)
    }

    fn preserves_late_original(&mut self, bytes: &[u8]) -> bool {
        let Some(mut records) = dtls_cold_records(bytes) else {
            return false;
        };
        let mut floor = self.floor;
        let matching = records.all(|incoming| {
            floor = floor.max(incoming.number);
            match incoming.identity {
                Some(identity) => identity == self.identity,
                None => self.records.iter().any(|record| {
                    record.number == incoming.number
                        && record.digest == record_digest(incoming.bytes)
                }),
            }
        });
        if matching {
            self.floor = floor;
        }
        matching
    }
}

fn record_digest(bytes: &[u8]) -> DtlsIdentity {
    digest(&SHA256, bytes)
        .as_ref()
        .try_into()
        .expect("SHA-256 length")
}

struct CookieWatch {
    cold: Box<ColdEvidence>,
    challenge: DtlsCookieChallenge,
}

impl CookieWatch {
    fn check(&self) -> DtlsCookieCheck<'_> {
        DtlsCookieCheck {
            cookie: &self.challenge.cookie,
            identity: &self.cold.identity,
            floor: self.cold.floor,
        }
    }
}

pub(super) struct DtlsFlightRepeat {
    inner: Box<dyn AsyncMessageStream>,
    budget: DtlsRepeatBudget,
    state: State,
    expiry: Option<Pin<Box<Sleep>>>,
    terminal_first_write_error: bool,
    paced: Option<Box<PacedRepeats>>,
    remaining_bytes: Option<u32>,
}

impl DtlsFlightRepeat {
    pub(super) fn new(
        inner: Box<dyn AsyncMessageStream>,
        budget: DtlsRepeatBudget,
        terminal_first_write_error: bool,
    ) -> Self {
        let strategy = DatagramStrategy::DtlsClientHelloRepeat(budget);
        note_udp(&*inner, strategy, NoteEvent::Selected);
        Self {
            inner,
            budget,
            state: State::First,
            expiry: None,
            terminal_first_write_error,
            paced: PacedRepeats::for_strategy(strategy),
            remaining_bytes: budget
                .one_shot()
                .max_repeat_payload_bytes()
                .map(RepeatPayloadLimit::as_bytes),
        }
    }

    fn note(&self, event: NoteEvent) {
        note_udp(
            &*self.inner,
            DatagramStrategy::DtlsClientHelloRepeat(self.budget),
            event,
        );
    }

    fn expire(&mut self, cx: &mut Context<'_>) {
        if let Some(expiry) = &mut self.expiry
            && (Instant::now() >= expiry.deadline() || expiry.as_mut().poll(cx).is_ready())
        {
            self.cancel_copies();
            self.note(NoteEvent::Repeat(super::RepeatStatus::Expired));
        }
    }

    fn cancel_paced(&mut self) {
        if let Some(paced) = &mut self.paced {
            paced.cancel_copies();
        }
    }

    fn close_watch(&mut self) {
        self.expiry = None;
        if !matches!(self.state, State::Failed) {
            self.state = State::Done;
        }
    }

    fn cancel_copies(&mut self) {
        self.cancel_paced();
        self.close_watch();
    }

    fn observe_peer(&mut self, bytes: &[u8]) {
        let verify = self
            .expiry
            .as_ref()
            .and_then(|_| DtlsHelloVerify::parse(bytes));
        if verify
            .as_ref()
            .is_some_and(|verify| self.is_duplicate_verify(verify))
        {
            return;
        }
        self.handle_verify(verify);
    }

    fn handle_verify(&mut self, verify: Option<DtlsHelloVerify<'_>>) {
        self.cancel_paced();
        let state = std::mem::replace(&mut self.state, State::Done);
        if let (State::AwaitVerify(cold), Some(verify)) = (state, verify)
            && cold.contains(verify.record_number)
        {
            self.state = State::AwaitCookie(CookieWatch {
                cold,
                challenge: verify.into_challenge(),
            });
        } else {
            self.close_watch();
        }
    }

    fn is_duplicate_verify(&self, verify: &DtlsHelloVerify<'_>) -> bool {
        let challenge = match &self.state {
            State::AwaitCookie(watch) => Some(&watch.challenge),
            State::Collecting(flight) => flight.cookie.as_ref().map(|watch| &watch.challenge),
            State::AfterCookie(challenge) => Some(challenge),
            _ => None,
        };
        challenge.is_some_and(|challenge| challenge.matches(verify))
    }

    fn finish_hello(&mut self, cookie: Option<CookieWatch>) {
        if let Some(watch) = cookie
            && self.paced.is_some()
        {
            // Only the challenge is needed to recognize duplicates during paced cookie copies.
            self.state = State::AfterCookie(watch.challenge);
        } else {
            self.close_watch();
        }
    }

    fn emit_single(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        accepted_at: Instant,
        deadline: Option<Instant>,
    ) {
        if let Some(paced) = &mut self.paced {
            let deadline = deadline.expect("paced DTLS has a window");
            let copies = DatagramStrategy::DtlsClientHelloRepeat(self.budget)
                .repeat_copies()
                .get();
            if let Some(event) = paced.enqueue(bytes, copies, accepted_at, deadline) {
                self.note(event);
            }
        } else {
            self.send_immediate(cx, bytes, deadline);
        }
    }

    fn emit_retained(&mut self, cx: &mut Context<'_>, original: Original, deadline: Instant) {
        if let Some(paced) = &mut self.paced {
            let copies = DatagramStrategy::DtlsClientHelloRepeat(self.budget)
                .repeat_copies()
                .get();
            if let Some(event) =
                paced.enqueue_owned(original.payload, copies, original.accepted_at, deadline)
            {
                self.note(event);
            }
        } else {
            self.send_immediate(cx, &original.payload, Some(deadline));
        }
    }

    fn send_immediate(&mut self, cx: &mut Context<'_>, bytes: &[u8], deadline: Option<Instant>) {
        send_udp_repeats(
            &mut *self.inner,
            DatagramStrategy::DtlsClientHelloRepeat(self.budget),
            cx,
            bytes,
            deadline,
            self.remaining_bytes.as_mut(),
        );
    }
    fn complete_write(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        result: Poll<io::Result<()>>,
        accepted_at: Option<Instant>,
    ) -> Poll<io::Result<()>> {
        match result {
            Poll::Ready(Ok(())) => {
                self.terminal_first_write_error = false;
                if let Some(accepted_at) = accepted_at {
                    self.accept_original(cx, bytes, accepted_at);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                self.cancel_copies();
                if self.terminal_first_write_error {
                    self.state = State::Failed;
                    return Poll::Ready(Err(terminal_datagram_write(error)));
                }
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_copies(&mut self, cx: &mut Context<'_>) {
        self.expire(cx);
        if let Some(paced) = &mut self.paced {
            paced.poll_one(
                &mut *self.inner,
                DatagramStrategy::DtlsClientHelloRepeat(self.budget),
                self.remaining_bytes.as_mut(),
                cx,
            );
        }
    }
}
mod flight;

impl AsyncWriteMessage for DtlsFlightRepeat {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<()>> {
        if matches!(self.state, State::Failed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        self.expire(cx);
        let result = Pin::new(&mut *self.inner).poll_write_message(cx, bytes);
        let accepted_at = (matches!(result, Poll::Ready(Ok(())))
            && !matches!(
                self.state,
                State::AfterCookie(_) | State::Done | State::Failed
            ))
        .then(Instant::now);
        if let Some(paced) = &mut self.paced {
            paced.original_polled(&result);
        }
        self.complete_write(cx, bytes, result, accepted_at)
    }
}

impl AsyncReadMessage for DtlsFlightRepeat {
    fn read_message_eof_on_empty(&self) -> bool {
        self.inner.read_message_eof_on_empty()
    }

    fn poll_read_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if matches!(this.state, State::Failed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let start = buffer.filled().len();
        let result = Pin::new(&mut *this.inner).poll_read_message(cx, buffer);
        if matches!(result, Poll::Ready(Ok(()))) {
            this.expire(cx);
            this.observe_peer(&buffer.filled()[start..]);
        } else if result.is_ready() {
            this.cancel_copies();
        } else {
            this.poll_copies(cx);
        }
        result
    }
}

impl AsyncFlushMessage for DtlsFlightRepeat {
    fn poll_flush_message(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.expire(cx);
        Pin::new(&mut *self.inner).poll_flush_message(cx)
    }
}

impl AsyncShutdownMessage for DtlsFlightRepeat {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.cancel_copies();
        Pin::new(&mut *self.inner).poll_shutdown_message(cx)
    }
}

impl AsyncPing for DtlsFlightRepeat {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Pin::new(&mut *self.inner).poll_write_ping(cx)
    }
}

impl AsyncMessageStream for DtlsFlightRepeat {
    fn flow(&self) -> Option<&std::sync::Arc<crate::control::flows::FlowEntry>> {
        self.inner.flow()
    }
}
