use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use blazecore_domain::anti_dpi::{
    InterWriteDelay, Strategy, StreamStrategy, TcpWritePlan, TlsRecordBoundaries, WriteBoundaries,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Sleep, sleep};

use crate::async_stream::{AsyncPing, AsyncStream};
use crate::control::connection_notes::ConnectionNotes;
use crate::control::flows::FlowEntry;

use super::tls_record::TlsRecord;
use super::{NoteEvent, PreparationStatus, PreparedSplits, note, strategy_kind};

pub(crate) fn wrap_tcp(
    stream: Box<dyn AsyncStream>,
    strategy: Strategy,
    prepared: PreparedSplits,
    flow: Option<&Arc<FlowEntry>>,
) -> Box<dyn AsyncStream> {
    let (write, delay) = write_plan(strategy, &prepared);
    let prelude_notes = prepare_notes(flow, strategy, prepared.preparation, write);
    if let Some(write) = write {
        return wrap_writes(
            stream,
            prepared.tls_records,
            write,
            delay,
            prelude_notes,
            flow.map(Arc::downgrade),
        );
    }
    let Some(tls) = prepared.tls_records else {
        return stream;
    };
    let notes =
        prelude_notes.filter(|_| matches!(prepared.preparation, PreparationStatus::Deferred));
    Box::new(TcpPrelude::for_tls(stream, tls).with_notes(notes))
}

fn prepare_notes(
    flow: Option<&Arc<FlowEntry>>,
    strategy: Strategy,
    preparation: PreparationStatus,
    write: Option<WriteBoundaries>,
) -> Option<PreludeNotes> {
    let notes = flow.and_then(|flow| flow.notes.as_ref());
    if let Some(notes) = notes {
        note_tcp_preparation(notes, strategy_kind(strategy), preparation, write);
    }
    notes.map(|notes| PreludeNotes {
        notes: Arc::downgrade(notes),
        strategy: strategy_kind(strategy),
    })
}

fn wrap_writes(
    stream: Box<dyn AsyncStream>,
    tls: Option<TlsRecordBoundaries>,
    write: WriteBoundaries,
    delay: InterWriteDelay,
    notes: Option<PreludeNotes>,
    flow: Option<Weak<FlowEntry>>,
) -> Box<dyn AsyncStream> {
    if let Some(tls) = tls {
        return Box::new(tls_then_write(stream, tls, write, delay, notes, flow));
    }
    Box::new(
        TcpPrelude::for_write_split(stream, write, delay)
            .with_notes(notes)
            .with_flow(flow),
    )
}
fn write_plan(
    strategy: Strategy,
    prepared: &PreparedSplits,
) -> (Option<WriteBoundaries>, InterWriteDelay) {
    match strategy {
        Strategy::Stream(StreamStrategy::TcpWriteSplit(plan))
        | Strategy::TcpPipeline {
            write: TcpWritePlan::Absolute(plan),
            ..
        } => (Some(plan.boundaries()), plan.inter_write_delay()),
        Strategy::Stream(StreamStrategy::TcpHostnameSplit(plan))
        | Strategy::TcpPipeline {
            write: TcpWritePlan::Hostname(plan),
            ..
        } => (prepared.write, plan.inter_write_delay()),
        Strategy::Stream(StreamStrategy::TcpClientHelloChunk(plan))
        | Strategy::TcpPipeline {
            write: TcpWritePlan::ClientHelloChunk(plan),
            ..
        } => (prepared.write, plan.inter_write_delay()),
        _ => (prepared.write, InterWriteDelay::default()),
    }
}

fn note_tcp_preparation(
    notes: &ConnectionNotes,
    strategy: &'static str,
    preparation: PreparationStatus,
    write: Option<WriteBoundaries>,
) {
    note(notes, strategy, NoteEvent::Selected);
    let event = match (write, preparation) {
        (Some(write), _) => NoteEvent::Prepared(Some(write.offsets().len())),
        (None, PreparationStatus::Prepared) => NoteEvent::Prepared(None),
        (None, PreparationStatus::NotApplicable) => NoteEvent::Skipped,
        (None, PreparationStatus::Deferred) => return,
    };
    note(notes, strategy, event);
}

fn tls_then_write<S>(
    stream: S,
    record_boundaries: TlsRecordBoundaries,
    write_boundaries: WriteBoundaries,
    inter_write_delay: InterWriteDelay,
    notes: Option<PreludeNotes>,
    flow: Option<Weak<FlowEntry>>,
) -> TcpPrelude<TcpPrelude<S>> {
    let writer = TcpPrelude::for_write_split(stream, write_boundaries, inter_write_delay)
        .with_notes(notes)
        .with_flow(flow);
    TcpPrelude::for_tls(writer, record_boundaries)
}

enum Prelude {
    Tls(TlsRecord),
    WriteSplit(WriteSplit),
    WritePause {
        timer: Pin<Box<Sleep>>,
        next: Option<WriteSplit>,
        #[cfg(any(target_os = "linux", test))]
        write_waiting: bool,
    },
    Done,
}

#[derive(Clone, Copy)]
struct WriteSplit {
    boundaries: WriteBoundaries,
    written: usize,
    next: usize,
    inter_write_delay: InterWriteDelay,
}

impl WriteSplit {
    fn remaining(&self) -> usize {
        self.boundaries.offsets()[self.next] as usize - self.written
    }

    fn advance(mut self, written: usize) -> Option<Self> {
        if written == self.remaining() {
            self.next += 1;
        }
        self.written += written;
        (self.next < self.boundaries.offsets().len()).then_some(self)
    }
}

/// Applies a stream strategy to the beginning of a direct TCP connection.
struct TcpPrelude<S> {
    inner: S,
    prelude: Prelude,
    notes: Option<PreludeNotes>,
    flow: Option<Weak<FlowEntry>>,
}

struct PreludeNotes {
    notes: Weak<ConnectionNotes>,
    strategy: &'static str,
}

impl PreludeNotes {
    fn record(&self, event: NoteEvent) {
        if let Some(notes) = self.notes.upgrade() {
            note(&notes, self.strategy, event);
        }
    }
}

impl<S> TcpPrelude<S> {
    fn for_tls(inner: S, boundaries: TlsRecordBoundaries) -> Self {
        Self {
            inner,
            prelude: Prelude::Tls(TlsRecord::new(boundaries)),
            notes: None,
            flow: None,
        }
    }

    fn for_write_split(
        inner: S,
        boundaries: WriteBoundaries,
        inter_write_delay: InterWriteDelay,
    ) -> Self {
        Self {
            inner,
            prelude: Prelude::WriteSplit(WriteSplit {
                boundaries,
                written: 0,
                next: 0,
                inter_write_delay,
            }),
            notes: None,
            flow: None,
        }
    }

    fn with_notes(mut self, notes: Option<PreludeNotes>) -> Self {
        self.notes = notes;
        self
    }

    fn with_flow(mut self, flow: Option<Weak<FlowEntry>>) -> Self {
        self.flow = flow;
        self
    }

    fn finish_prefix(&mut self) {
        if let Prelude::Tls(tls) = &mut self.prelude {
            tls.finish_prefix();
            if self.notes.is_some() {
                note_deferred_tls(&mut self.notes, tls.preparation());
            }
        }
    }

    fn record_write_boundary(&self, ordinal: usize) {
        if let Some(flow) = self.flow.as_ref().and_then(Weak::upgrade) {
            flow.counters.record_tcp_write_boundary();
        }
        if let Some(notes) = &self.notes {
            notes.record(NoteEvent::WriteBoundary(ordinal));
        }
    }

    fn finish_write_boundaries(&mut self) {
        let notes = self.notes.take();
        let flow = self.flow.take();
        let split = match &self.prelude {
            Prelude::WriteSplit(split)
            | Prelude::WritePause {
                next: Some(split), ..
            } => split,
            _ => return,
        };
        let skipped = split.boundaries.offsets().len() - split.next;
        if let Some(flow) = flow.and_then(|flow| flow.upgrade()) {
            let count = u8::try_from(skipped).expect("at most eight TCP write boundaries");
            flow.counters.record_tcp_write_skipped(count);
        }
        if let Some(notes) = notes {
            notes.record(NoteEvent::WriteSkipped(skipped));
        }
    }

    #[cfg(any(target_os = "linux", test))]
    fn poll_final_write_pause(&mut self, cx: &mut Context<'_>) {
        let Prelude::WritePause {
            timer,
            next: None,
            write_waiting,
        } = &mut self.prelude
        else {
            return;
        };
        // A pending write already registered its waker. A split read must
        // leave it in place.
        let elapsed = if *write_waiting {
            timer.is_elapsed()
        } else {
            timer.as_mut().poll(cx).is_ready()
        };
        if elapsed {
            self.prelude = Prelude::Done;
        }
    }
}

fn note_deferred_tls(notes: &mut Option<PreludeNotes>, status: PreparationStatus) {
    let event = match status {
        PreparationStatus::Prepared => NoteEvent::Prepared(None),
        PreparationStatus::NotApplicable => NoteEvent::Skipped,
        PreparationStatus::Deferred => return,
    };
    if let Some(notes) = notes.take() {
        notes.record(event);
    }
}

impl<S: AsyncWrite + Unpin> TcpPrelude<S> {
    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Prelude::Tls(tls) = &mut self.prelude else {
            return Poll::Ready(Ok(()));
        };
        ready!(tls.poll_pending(&mut self.inner, cx))?;
        if tls.is_done() {
            self.prelude = Prelude::Done;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_split_write(
        &mut self,
        cx: &mut Context<'_>,
        input: &[u8],
        split: WriteSplit,
    ) -> Poll<io::Result<usize>> {
        let remaining = split.remaining();
        let input = &input[..input.len().min(remaining)];
        let written = ready!(Pin::new(&mut self.inner).poll_write(cx, input))?;
        let reached = written == remaining;
        self.advance_split(split, written, reached);
        if reached {
            self.record_write_boundary(split.next + 1);
        }
        Poll::Ready(Ok(written))
    }

    fn advance_split(&mut self, split: WriteSplit, written: usize, reached: bool) {
        let next = split.advance(written);
        let delay_ms = if reached {
            split.inter_write_delay.at_boundary(split.next)
        } else {
            0
        };
        self.prelude = if delay_ms != 0 {
            let delay = Duration::from_millis(u64::from(delay_ms));
            Prelude::WritePause {
                timer: Box::pin(sleep(delay)),
                next,
                #[cfg(any(target_os = "linux", test))]
                write_waiting: false,
            }
        } else {
            next.map_or(Prelude::Done, Prelude::WriteSplit)
        };
    }

    fn poll_after_write_pause(
        &mut self,
        cx: &mut Context<'_>,
        input: &[u8],
        next: Option<WriteSplit>,
    ) -> Poll<io::Result<usize>> {
        self.prelude = next.map_or(Prelude::Done, Prelude::WriteSplit);
        match next {
            Some(split) => self.poll_split_write(cx, input, split),
            None => Pin::new(&mut self.inner).poll_write(cx, input),
        }
    }
    fn poll_pause(&mut self, cx: &mut Context<'_>, input: &[u8]) -> Poll<io::Result<usize>> {
        let Prelude::WritePause {
            timer,
            next,
            #[cfg(any(target_os = "linux", test))]
            write_waiting,
        } = &mut self.prelude
        else {
            unreachable!()
        };
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let ready = timer.as_mut().poll(cx);
        #[cfg(any(target_os = "linux", test))]
        if next.is_none() && ready.is_pending() {
            *write_waiting = true;
        }
        ready!(ready);
        let next = *next;
        self.poll_after_write_pause(cx, input, next)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TcpPrelude<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Incoming traffic can still make progress while an outgoing write is pending.
        if let Poll::Ready(Err(error)) = self.poll_pending(cx) {
            return Poll::Ready(Err(error));
        }
        // The relay polls the reverse read and rechecks raw-socket eligibility
        // even when there are no more bytes to write after the final boundary.
        #[cfg(target_os = "linux")]
        self.poll_final_write_pause(cx);
        Pin::new(&mut self.inner).poll_read(cx, out)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TcpPrelude<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(this.poll_pending(cx))?;
        match &mut this.prelude {
            Prelude::WriteSplit(split) => {
                let split = *split;
                this.poll_split_write(cx, input, split)
            }
            Prelude::WritePause { .. } => this.poll_pause(cx, input),
            Prelude::Tls(tls) => {
                let result = tls.poll_write(&mut this.inner, cx, input);
                if this.notes.is_some() {
                    note_deferred_tls(&mut this.notes, tls.preparation());
                }
                result
            }
            Prelude::Done => Pin::new(&mut this.inner).poll_write(cx, input),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.finish_prefix();
        ready!(self.poll_pending(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.finish_prefix();
        ready!(self.poll_pending(cx))?;
        ready!(Pin::new(&mut self.inner).poll_shutdown(cx))?;
        self.finish_write_boundaries();
        if matches!(self.prelude, Prelude::WritePause { .. }) {
            self.prelude = Prelude::Done;
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncPing + Unpin> AsyncPing for TcpPrelude<S> {
    fn supports_ping(&self) -> bool {
        self.inner.supports_ping()
    }

    fn poll_write_ping(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Pin::new(&mut self.get_mut().inner).poll_write_ping(cx)
    }
}

impl<S: AsyncStream> AsyncStream for TcpPrelude<S> {
    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.peer_addr()
    }

    #[cfg(target_os = "linux")]
    fn plain_tcp(&self) -> Option<&tokio::net::TcpStream> {
        match &self.prelude {
            Prelude::Done => self.inner.plain_tcp(),
            Prelude::Tls(tls) if tls.is_done() => self.inner.plain_tcp(),
            // A pending final write pause also keeps splice off the raw socket.
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
