//! A required route must select an applicable strategy before any native write.
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll, Waker};

use blazecore_domain::anti_dpi::{DatagramStrategy, UdpProfiles};
use tokio::io::ReadBuf;

use super::UdpFirstProtocol;
use super::one_shot_repeat::one_shot_eligibility;
use super::quic_reorder::QuicInitialReorder;
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
    AsyncWriteMessage, terminal_datagram_write,
};
use crate::control::flows::{FlowEntry, FlowRegistry};
use crate::sniff::udp::{RepeatInitial, RepeatProgress, discord_ip_discovery_request};

#[derive(Clone)]
pub(super) struct Required(Weak<FlowRegistry>);

impl Required {
    pub(super) fn reject(self) -> io::Error {
        if let Some(registry) = self.0.upgrade() {
            registry.record_required_failure();
        }
        terminal_datagram_write(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "required Anti-DPI strategy cannot process this datagram",
        ))
    }
}

fn select(profiles: UdpProfiles, bytes: &[u8]) -> Option<DatagramStrategy> {
    let strategy = match profiles {
        UdpProfiles::Fixed(strategy) => strategy,
        UdpProfiles::ByProtocol(map) => match UdpFirstProtocol::detect(bytes) {
            UdpFirstProtocol::Quic => map.quic(),
            UdpFirstProtocol::Discord => map.discord(),
            UdpFirstProtocol::Stun { .. } => map.stun(),
            UdpFirstProtocol::Wireguard { .. } => map.wireguard(),
            UdpFirstProtocol::Dtls { .. } => map.dtls(),
            UdpFirstProtocol::Unrecognized => None,
        }?,
    };
    if exceeds_limit(strategy, bytes.len()) {
        return None;
    }
    applicable(strategy, bytes).then_some(strategy)
}
fn exceeds_limit(strategy: DatagramStrategy, len: usize) -> bool {
    let limit = strategy
        .quic_repeat_budget()
        .and_then(|b| b.max_repeat_payload_bytes())
        .or_else(|| {
            strategy
                .one_shot_budget()
                .and_then(|b| b.max_repeat_payload_bytes())
        });
    limit.is_some_and(|max| len > max.as_bytes() as usize)
}

fn applicable(strategy: DatagramStrategy, bytes: &[u8]) -> bool {
    match strategy {
        // The reorder adapter validates the whole flight before releasing any original.
        DatagramStrategy::QuicInitialReorder(_) => true,
        DatagramStrategy::UdpInitialRepeat(_) if discord_ip_discovery_request(bytes) => true,
        DatagramStrategy::QuicInitialRepeat(_) | DatagramStrategy::UdpInitialRepeat(_) => matches!(
            RepeatInitial::start(bytes),
            Some(
                RepeatProgress::Complete { repeat: true }
                    | RepeatProgress::Incomplete { repeat: true, .. }
            )
        ),
        _ => one_shot_eligibility(strategy, bytes) == Some(true),
    }
}

pub(crate) fn wrap_required_udp(
    stream: Box<dyn AsyncMessageStream>,
    profiles: UdpProfiles,
    registry: Option<&Arc<FlowRegistry>>,
) -> Box<dyn AsyncMessageStream> {
    Box::new(FirstWrite {
        inner: Some(stream),
        profiles: Some(profiles),
        policy: Required(registry.map(Arc::downgrade).unwrap_or_default()),
        pending: None,
        reader: None,
    })
}

struct FirstWrite {
    inner: Option<Box<dyn AsyncMessageStream>>,
    profiles: Option<UdpProfiles>,
    policy: Required,
    pending: Option<Box<[u8]>>,
    reader: Option<Waker>,
}

impl FirstWrite {
    fn prepare(&mut self, profiles: UdpProfiles, bytes: &[u8]) -> io::Result<()> {
        let stream = self.inner.take().ok_or(io::ErrorKind::BrokenPipe)?;
        if let Some(reader) = self.reader.take() {
            reader.wake();
        }
        let strategy = select(profiles, bytes).ok_or_else(|| self.policy.clone().reject())?;
        self.inner = Some(match strategy {
            DatagramStrategy::QuicInitialReorder(budget) => {
                Box::new(QuicInitialReorder::new(stream, budget).required(self.policy.clone()))
            }
            _ => super::wrap_udp(stream, Some(UdpProfiles::Fixed(strategy)), None),
        });
        Ok(())
    }

    fn stream(&mut self) -> io::Result<Pin<&mut dyn AsyncMessageStream>> {
        match self.inner.as_mut() {
            Some(stream) => Ok(Pin::new(&mut **stream)),
            None => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
    fn check_pending(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self
            .pending
            .as_deref()
            .is_some_and(|original| original != bytes)
        {
            self.inner = None;
            return Err(self.policy.clone().reject());
        }
        Ok(())
    }
}

impl AsyncWriteMessage for FirstWrite {
    fn poll_write_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<()>> {
        let first = self.profiles.take();
        if let Some(profiles) = first {
            self.prepare(profiles, bytes)?;
        }
        self.check_pending(bytes)?;
        let result = self.stream()?.poll_write_message(cx, bytes);
        if first.is_some() && result.is_pending() {
            self.pending = Some(bytes.into());
        } else if result.is_ready() {
            if matches!(result, Poll::Ready(Err(_))) && (first.is_some() || self.pending.is_some())
            {
                self.inner = None;
            }
            self.pending = None;
        }
        result
    }
}

impl AsyncReadMessage for FirstWrite {
    fn read_message_eof_on_empty(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|s| s.read_message_eof_on_empty())
    }

    fn poll_read_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.profiles.is_some() {
            self.reader = Some(cx.waker().clone());
            return Poll::Pending;
        }
        self.stream()?.poll_read_message(cx, buf)
    }
}

impl AsyncFlushMessage for FirstWrite {
    fn poll_flush_message(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream()?.poll_flush_message(cx)
    }
}

impl AsyncShutdownMessage for FirstWrite {
    fn poll_shutdown_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.stream()?.poll_shutdown_message(cx)
    }
}

impl AsyncPing for FirstWrite {
    fn supports_ping(&self) -> bool {
        self.inner.as_ref().is_some_and(|s| s.supports_ping())
    }

    fn poll_write_ping(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        self.stream()?.poll_write_ping(cx)
    }
}

impl AsyncMessageStream for FirstWrite {
    fn flow(&self) -> Option<&Arc<FlowEntry>> {
        self.inner.as_ref()?.flow()
    }

    fn waiting_for_next_datagram(&self) -> bool {
        self.inner
            .as_ref()
            .is_some_and(|s| s.waiting_for_next_datagram())
    }
}
