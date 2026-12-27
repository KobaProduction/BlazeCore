use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use blazecore_application::datagram_association::open_relay;
use bytes::Bytes;
use tokio::io::ReadBuf;
use tokio::sync::{Mutex, mpsc};
use tokio::time::Instant;

use crate::address::NetLocation;
use crate::async_stream::{
    AsyncFlushMessage, AsyncPing, AsyncReadTargetedMessage, AsyncShutdownMessage,
    AsyncTargetedMessageStream, AsyncWriteSourcedMessage,
};
use crate::client_proxy_selector::ClientProxySelector;
use crate::resolver::Resolver;

use super::{ServerStream, run_udp_routing};

#[cfg(test)]
const QUEUE_SIZE: usize = blazecore_domain::datagram_association::RELAY_CHANNEL_CAPACITY;
type Reply = (Vec<u8>, NetLocation);

/// Opens one addressed UDP association for the connection's current peer.
pub(crate) type OpenUdpAssociation =
    Arc<dyn Fn(SocketAddr) -> io::Result<Arc<UdpAssociation>> + Send + Sync>;

pub(crate) fn routed_association_opener(
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> OpenUdpAssociation {
    let resources = Arc::clone(resources);
    Arc::new(move |peer| {
        UdpAssociation::open(selector.clone(), resolver.clone(), Some(peer), &resources)
            .map(Arc::new)
    })
}

/// Datagram handle shared by the protocol's receive and reply paths.
pub(crate) struct UdpAssociation {
    _permit: crate::resources::BudgetPermit,
    tx: mpsc::Sender<(Bytes, NetLocation)>,
    rx: Mutex<mpsc::Receiver<Reply>>,
    task: tokio::task::AbortHandle,
    last_activity: parking_lot::Mutex<Instant>,
}

impl UdpAssociation {
    fn open(
        selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        peer: Option<std::net::SocketAddr>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> io::Result<Self> {
        let (permit, ((tx, input), (output, rx))) = open_relay(
            || resources.try_stream(),
            |capacity| (mpsc::channel(capacity), mpsc::channel(capacity)),
        )
        .ok_or_else(crate::resources::exhausted)?;
        let stream = ChannelStream {
            input,
            output,
            peer,
        };
        let task = stream.start(selector, resolver, resources.clone());
        Ok(Self {
            _permit: permit,
            tx,
            rx: Mutex::new(rx),
            task,
            last_activity: parking_lot::Mutex::new(Instant::now()),
        })
    }

    pub fn idle_for(&self) -> std::time::Duration {
        self.last_activity.lock().elapsed()
    }

    pub fn send_to(&self, data: Bytes, target: NetLocation) -> io::Result<()> {
        if data.len() > crate::udp_fragments::MAX_UDP_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP payload too large",
            ));
        }
        *self.last_activity.lock() = Instant::now();
        match self.tx.try_send((data, target)) {
            Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "UDP relay closed",
            )),
        }
    }

    pub async fn recv(&self) -> io::Result<Reply> {
        let reply = self
            .rx
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "UDP relay closed"))?;
        *self.last_activity.lock() = Instant::now();
        Ok(reply)
    }
}

impl Drop for UdpAssociation {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct ChannelStream {
    peer: Option<std::net::SocketAddr>,
    input: mpsc::Receiver<(Bytes, NetLocation)>,
    output: mpsc::Sender<Reply>,
}

impl ChannelStream {
    fn start(
        self,
        selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        resources: Arc<crate::resources::ResourceScope>,
    ) -> tokio::task::AbortHandle {
        tokio::spawn(crate::inbound_access::inherit_accounting(async move {
            let _ = run_udp_routing(
                ServerStream::Targeted(Box::new(self)),
                selector,
                resolver,
                false,
                &resources,
            )
            .await;
        }))
        .abort_handle()
    }
}
impl AsyncReadTargetedMessage for ChannelStream {
    fn targeted_eof_on_empty(&self) -> bool {
        false
    }
    fn poll_read_targeted_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<NetLocation>> {
        match ready!(self.input.poll_recv(cx)) {
            Some((data, target)) => {
                if data.len() > buf.remaining() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "UDP read buffer too short",
                    )));
                }
                buf.put_slice(&data);
                Poll::Ready(Ok(target))
            }
            None => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "UDP association closed",
            ))),
        }
    }
}

impl AsyncWriteSourcedMessage for ChannelStream {
    fn poll_write_sourced_message(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
        source: &NetLocation,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(match self.output.try_reserve() {
            Ok(permit) => {
                permit.send((data.to_vec(), source.clone()));
                Ok(())
            }
            Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "UDP association closed",
            )),
        })
    }
}
impl AsyncFlushMessage for ChannelStream {
    fn poll_flush_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl AsyncShutdownMessage for ChannelStream {
    fn poll_shutdown_message(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
impl AsyncPing for ChannelStream {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}
impl AsyncTargetedMessageStream for ChannelStream {
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.peer
    }
}

#[cfg(test)]
mod tests;
