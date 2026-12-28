use std::{fmt::Debug, io, sync::Arc};

use async_trait::async_trait;

use crate::{
    address::NetLocation,
    async_stream::{AsyncMessageStream, AsyncStream},
    quic_endpoint::QuicEndpoint,
};

/// Identity of the selected route, not merely its destination. Connector instances
/// are retained by the dialer, so their addresses cannot be recycled while pooled.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct RouteKey(pub Vec<usize>);

#[derive(Clone, Debug)]
pub struct RouteNetwork {
    revision: crate::resources::NetworkRevision,
    checkpoint: crate::resources::NetworkCheckpoint,
}

impl RouteNetwork {
    pub(crate) fn capture(revision: &crate::resources::NetworkRevision) -> Self {
        Self {
            revision: revision.clone(),
            checkpoint: revision.checkpoint(),
        }
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.checkpoint.epoch()
    }

    pub(crate) fn is_current(&self) -> bool {
        self.revision.checkpoint() == self.checkpoint
    }

    pub(crate) async fn guard<T>(
        &self,
        work: impl std::future::Future<Output = T>,
    ) -> io::Result<T> {
        self.revision.while_current(self.checkpoint, work).await
    }
}

pub struct QuicCarrier {
    pub connection: quinn::Connection,
    pub(crate) _endpoint: Arc<QuicEndpoint>,
}

#[async_trait]
pub trait CarrierDialer: Debug + Send + Sync {
    fn route_key(&self) -> &RouteKey;
    fn network(&self) -> Option<RouteNetwork> {
        None
    }
    fn native_socket_resolver(&self) -> io::Result<&Arc<dyn crate::resolver::Resolver>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "alternate XHTTP socket requires a first-hop proxy",
        ))
    }
    fn native_tcp(
        &self,
        _alternate: Option<&NetLocation>,
    ) -> Option<super::socket_connector_impl::NativeTcp<'_>> {
        None
    }
    async fn open_stream(&self) -> io::Result<Box<dyn AsyncStream>>;
    async fn open_stream_to(&self, _target: &NetLocation) -> io::Result<Box<dyn AsyncStream>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "carrier does not support an alternate TCP destination",
        ))
    }
    fn target(&self) -> Option<&NetLocation> {
        None
    }
    fn has_direct_peer(&self) -> bool {
        false
    }
    async fn open_datagram_to(
        &self,
        _target: &NetLocation,
    ) -> io::Result<Box<dyn AsyncMessageStream>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "carrier cannot open an alternate UDP destination",
        ))
    }
    async fn open_quic(&self) -> io::Result<QuicCarrier> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native QUIC requires a first-hop QUIC carrier",
        ))
    }
    async fn open_quic_to(&self, _target: &NetLocation) -> io::Result<QuicCarrier> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "carrier does not support an alternate QUIC destination",
        ))
    }
}
