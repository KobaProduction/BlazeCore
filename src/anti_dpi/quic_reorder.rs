use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, Waker, ready};
use std::time::Duration;

use blazecore_domain::anti_dpi::{DatagramStrategy, QuicReorderBudget};
use tokio::io::ReadBuf;
use tokio::time::{Instant, Sleep, sleep_until};

use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
    AsyncWriteMessage, terminal_datagram_write,
};
use crate::sniff::udp::{InitialReorderFlight, RetryHint, RetryOriginal};

use super::{NoteEvent, note_udp};

const RETRY_OBSERVATION_WINDOW: Duration = Duration::from_millis(300);
// With an 8-bit truncated PN, the earliest PN must stay within the receive
// window even if the latest PN advances the expected value by one.
const MAX_REORDER_PN_SPAN: u64 = 126;

enum FirstFlight {
    First { terminal_write_error: bool },
    StrictPassthrough,
    PassthroughPending,
    Waiting(Held),
    Sending(SendQueue),
    Pass,
    Failed,
}

struct Held {
    originals: Box<Originals>,
    assembly: InitialReorderFlight,
    timer: Pin<Box<Sleep>>,
    flush: Option<Waker>,
}

mod queue;
use queue::{Originals, SendQueue};

struct RetryWatch {
    original: RetryOriginal,
    first_accepted_deadline: Option<Instant>,
    hint: Option<RetryHint>,
    packet_number_floor: u64,
}

pub(super) struct QuicInitialReorder {
    inner: Box<dyn AsyncMessageStream>,
    budget: QuicReorderBudget,
    flight: FirstFlight,
    retry: Option<Box<RetryWatch>>,
    required: Option<super::required_udp::Required>,
}

impl QuicInitialReorder {
    pub(super) fn new(inner: Box<dyn AsyncMessageStream>, budget: QuicReorderBudget) -> Self {
        Self::with_first_write_policy(inner, budget, false)
    }

    pub(super) fn with_first_write_policy(
        inner: Box<dyn AsyncMessageStream>,
        budget: QuicReorderBudget,
        terminal_write_error: bool,
    ) -> Self {
        note_udp(
            &*inner,
            DatagramStrategy::QuicInitialReorder(budget),
            NoteEvent::Selected,
        );
        Self {
            inner,
            budget,
            flight: FirstFlight::First {
                terminal_write_error,
            },
            retry: None,
            required: None,
        }
    }

    pub(super) fn required(mut self, policy: super::required_udp::Required) -> Self {
        self.required = Some(policy);
        self
    }

    fn reject(&mut self, policy: super::required_udp::Required) -> io::Error {
        self.flight = FirstFlight::Failed;
        self.retry = None;
        policy.reject()
    }

    fn start_cold(&mut self, bytes: &[u8]) -> bool {
        let Some((assembly, original)) = InitialReorderFlight::start_cold(bytes) else {
            return false;
        };
        self.retry = Some(Box::new(RetryWatch {
            original,
            first_accepted_deadline: None,
            hint: None,
            packet_number_floor: 0,
        }));
        if let Some(assembly) = assembly {
            self.hold(bytes, assembly, None);
            return true;
        }
        false
    }

    fn hold(&mut self, bytes: &[u8], assembly: InitialReorderFlight, limit: Option<Instant>) {
        let deadline = Instant::now() + Duration::from_millis(u64::from(self.budget.hold_ms()));
        self.flight = FirstFlight::Waiting(Held {
            originals: Originals::new(bytes, assembly.last_packet_number()),
            assembly,
            timer: Box::pin(sleep_until(
                limit.map_or(deadline, |limit| limit.min(deadline)),
            )),
            flush: None,
        });
    }

    fn collect(&mut self, mut held: Held, bytes: &[u8]) -> bool {
        let deadline = held.timer.deadline();
        let progress = (Instant::now() < deadline)
            .then(|| held.assembly.push(held.originals.first_payload(), bytes))
            .flatten()
            .filter(|_| Instant::now() < deadline)
            .filter(|progress| {
                progress.complete || held.originals.count + 1 != self.budget.max_initial_datagrams()
            });
        let Some(progress) = progress else {
            // Drain the held FIFO before forwarding this non-partner as an ordinary write.
            self.finish_wait(held, false);
            return false;
        };
        held.originals.push(bytes, progress.packet_number);
        if progress.complete {
            self.finish_wait(held, true);
        } else {
            self.flight = FirstFlight::Waiting(held);
        }
        true
    }

    fn finish_wait(&mut self, held: Held, validated: bool) {
        self.flight = FirstFlight::Sending(SendQueue::new(
            held.originals,
            held.timer,
            validated,
            self.budget,
        ));
        if let Some(waiter) = held.flush {
            waiter.wake();
        }
    }

    fn expire_retry_watch(&mut self) {
        if self
            .retry
            .as_ref()
            .and_then(|watch| watch.first_accepted_deadline)
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.retry = None;
        }
    }

    fn observe_retry_reply(&mut self, bytes: &[u8]) {
        if let Some(watch) = &mut self.retry
            && (watch.first_accepted_deadline.is_none()
                || !watch.original.observe_retry(bytes, &mut watch.hint))
        {
            self.retry = None;
        }
    }

    fn start_after_retry(&mut self, bytes: &[u8]) -> bool {
        let Some(watch) = self.take_retry(bytes) else {
            return false;
        };

        let deadline = watch
            .first_accepted_deadline
            .expect("accepted a cold Initial");
        if Instant::now() >= deadline {
            return false;
        }
        let hint = watch.hint.as_ref().expect("observed a Retry");
        let assembly =
            watch
                .original
                .follow_reorder_initial(hint, watch.packet_number_floor, bytes);
        if let Some(assembly) = assembly.filter(|_| Instant::now() < deadline) {
            self.hold(bytes, assembly, Some(deadline));
            return true;
        }
        false
    }

    fn take_retry(&mut self, bytes: &[u8]) -> Option<Box<RetryWatch>> {
        if self.retry.as_ref().is_none_or(|watch| {
            watch.hint.is_none() || watch.original.matches_reorder_cold_initial(bytes)
        }) {
            return None;
        }
        self.retry.take()
    }

    fn release(&mut self) {
        if matches!(self.flight, FirstFlight::Waiting(_))
            && let FirstFlight::Waiting(held) =
                std::mem::replace(&mut self.flight, FirstFlight::Pass)
        {
            self.finish_wait(held, false);
        }
    }

    fn drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let FirstFlight::Sending(queue) = &mut self.flight else {
            return match self.flight {
                FirstFlight::Failed => Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
                _ => Poll::Ready(Ok(())),
            };
        };
        if !queue.reordered
            && queue.pacing.is_none()
            && let Some(policy) = self.required.take()
        {
            return Poll::Ready(Err(self.reject(policy)));
        }
        if let Err(error) = ready!(queue.poll_send(cx, &mut *self.inner, self.retry.as_deref_mut()))
        {
            return self.fail_send(error);
        }
        queue.report(&*self.inner, self.budget);
        self.flight = FirstFlight::Pass;
        Poll::Ready(Ok(()))
    }
    fn fail_send(&mut self, error: io::Error) -> Poll<io::Result<()>> {
        self.flight = FirstFlight::Failed;
        self.retry = None;
        Poll::Ready(Err(terminal_datagram_write(error)))
    }

    fn poll_original(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<()>> {
        match Pin::new(&mut *self.inner).poll_write_message(cx, bytes) {
            Poll::Ready(Ok(())) => {
                self.observe_accepted_passthrough(bytes);
                self.flight = FirstFlight::Pass;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => self.original_error(error),
            Poll::Pending => {
                if matches!(self.flight, FirstFlight::Pass) {
                    self.flight = FirstFlight::PassthroughPending;
                }
                Poll::Pending
            }
        }
    }

    fn original_error(&mut self, error: io::Error) -> Poll<io::Result<()>> {
        self.retry = None;
        if matches!(self.flight, FirstFlight::StrictPassthrough) {
            self.flight = FirstFlight::Failed;
            return Poll::Ready(Err(terminal_datagram_write(error)));
        }
        self.flight = FirstFlight::Pass;
        Poll::Ready(Err(error))
    }

    fn observe_accepted_passthrough(&mut self, bytes: &[u8]) {
        let Some(watch) = self.retry.as_deref_mut() else {
            return;
        };
        if watch.first_accepted_deadline.is_none() {
            record_native_acceptance(Some(watch), 0);
        } else if let Some(number) = watch.original.reorder_cold_packet_number(bytes) {
            watch.packet_number_floor = watch.packet_number_floor.max(number);
        }
    }
    fn stage(&mut self, bytes: &[u8]) -> io::Result<bool> {
        match std::mem::replace(&mut self.flight, FirstFlight::Pass) {
            FirstFlight::First {
                terminal_write_error,
            } => self.stage_first(bytes, terminal_write_error),
            FirstFlight::Waiting(held) => Ok(self.collect(held, bytes)),
            other => {
                self.flight = other;
                Ok(false)
            }
        }
    }
    fn stage_first(&mut self, bytes: &[u8], terminal_write_error: bool) -> io::Result<bool> {
        if self.start_cold(bytes) {
            return Ok(true);
        }
        if let Some(policy) = self.required.take() {
            return Err(self.reject(policy));
        }
        if terminal_write_error {
            self.flight = FirstFlight::StrictPassthrough;
        }
        Ok(false)
    }
}

fn record_native_acceptance(watch: Option<&mut RetryWatch>, packet_number: u64) {
    if let Some(watch) = watch {
        watch
            .first_accepted_deadline
            .get_or_insert_with(|| Instant::now() + RETRY_OBSERVATION_WINDOW);
        watch.packet_number_floor = watch.packet_number_floor.max(packet_number);
    }
}

impl AsyncWriteMessage for QuicInitialReorder {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<()>> {
        self.expire_retry_watch();
        if self.stage(bytes)? {
            return Poll::Ready(Ok(()));
        }
        ready!(self.drain(cx))?;
        if matches!(self.flight, FirstFlight::Pass) && self.start_after_retry(bytes) {
            return Poll::Ready(Ok(()));
        }
        self.poll_original(cx, bytes)
    }
}

impl AsyncReadMessage for QuicInitialReorder {
    fn read_message_eof_on_empty(&self) -> bool {
        self.inner.read_message_eof_on_empty()
    }

    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.expire_retry_watch();
        if matches!(self.flight, FirstFlight::Failed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let start = buffer.filled().len();
        match Pin::new(&mut *self.inner).poll_read_message(cx, buffer) {
            Poll::Ready(Ok(())) => {
                self.release();
                self.observe_retry_reply(&buffer.filled()[start..]);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                self.release();
                self.retry = None;
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncFlushMessage for QuicInitialReorder {
    fn poll_flush_message(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.expire_retry_watch();
        if let FirstFlight::Waiting(held) = &mut self.flight {
            held.flush = Some(cx.waker().clone());
            ready!(held.timer.as_mut().poll(cx));
            self.release();
        }
        ready!(self.drain(cx))?;
        Pin::new(&mut *self.inner).poll_flush_message(cx)
    }
}

impl AsyncShutdownMessage for QuicInitialReorder {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.retry = None;
        self.release();
        if let FirstFlight::Sending(queue) = &mut self.flight {
            queue.pacing = None;
        }
        ready!(self.drain(cx))?;
        Pin::new(&mut *self.inner).poll_shutdown_message(cx)
    }
}

impl AsyncPing for QuicInitialReorder {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Pin::new(&mut *self.inner).poll_write_ping(cx)
    }
}

impl AsyncMessageStream for QuicInitialReorder {
    fn flow(&self) -> Option<&std::sync::Arc<crate::control::flows::FlowEntry>> {
        self.inner.flow()
    }

    fn waiting_for_next_datagram(&self) -> bool {
        matches!(self.flight, FirstFlight::Waiting(_))
    }
}

#[test]
fn staged_initial_reorder_preserves_fifo_or_reverses_all_four_originals() {
    let payloads = [b"first".as_slice(), b"second", b"third", b"fourth"];
    for (reverse, expected) in [(false, [0, 1, 2, 3]), (true, [3, 2, 1, 0])] {
        let mut originals = Originals::new(payloads[0], 0);
        for (index, payload) in payloads.iter().enumerate().skip(1) {
            originals.push(payload, index as u64);
        }
        if reverse {
            assert!(originals.order_for_send(None));
        }
        for (packet, index) in originals.packets.iter().zip(expected) {
            let packet = packet.as_ref().unwrap();
            assert_eq!(&*packet.payload, payloads[index]);
            assert_eq!(packet.packet_number, index as u64);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn default_initial_reorder_keeps_fifo_beyond_the_packet_number_window() {
    let budget = QuicReorderBudget::default()
        .with_inter_send_delay_ms(20)
        .unwrap();
    for (last, reorder, expected) in [(134, true, [134, 8]), (135, false, [8, 135])] {
        let mut originals = Originals::new(b"first", 8);
        originals.push(b"second", last);
        let timer = Box::pin(sleep_until(Instant::now() + Duration::from_secs(1)));
        let queue = SendQueue::new(originals, timer, true, budget);
        let actual: [u64; 2] = std::array::from_fn(|index| {
            queue.originals.packets[index]
                .as_ref()
                .unwrap()
                .packet_number
        });
        assert_eq!(actual, expected);
        assert_eq!(queue.reordered, reorder);
        assert_eq!(queue.pacing.is_some(), reorder);
    }
}

#[tokio::test(start_paused = true)]
async fn staged_initial_reorder_projects_order_and_paces_only_committed_flights() {
    let budget = reorder_budget();
    let mut queue = SendQueue::new(originals(126), timer(), true, budget);
    assert!(queue.reordered);
    assert_eq!(order(&queue), [0, 126, 1]);
    check_pacing(&mut queue).await;

    for (validated, last) in [(false, 126), (true, 127)] {
        let queue = SendQueue::new(originals(last), timer(), validated, budget);
        assert_eq!(order(&queue), [0, 1, last]);
        assert!(!queue.reordered);
        assert!(queue.pacing.is_none());
    }
    let identity = budget.with_initial_order(&[4, 1, 2, 3]).unwrap();
    let queue = SendQueue::new(originals(126), timer(), true, identity);
    assert_eq!(order(&queue), [0, 1, 126]);
    assert!(!queue.reordered);
    assert!(queue.pacing.is_some());
}

#[cfg(test)]
mod checks;
#[cfg(test)]
use checks::*;
