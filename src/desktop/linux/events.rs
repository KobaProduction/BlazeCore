use std::io;

use futures::StreamExt;
use rtnetlink::packet_core::NetlinkPayload;
use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::{Handle, MulticastGroup};
use tokio::sync::mpsc;
use tokio_util::task::AbortOnDropHandle;

use crate::resources::{NetworkObserver, NetworkRevision};

pub(crate) struct NetworkEvents {
    handle: Handle,
    changes: mpsc::Receiver<()>,
    observer: NetworkObserver,
    _connection: AbortOnDropHandle<()>,
    _events: AbortOnDropHandle<()>,
}

impl NetworkEvents {
    pub(crate) fn new(revision: NetworkRevision) -> io::Result<Self> {
        Self::with_listener(revision, |_| {})
    }

    pub(super) fn with_listener(
        revision: NetworkRevision,
        listener: impl Fn(&RouteNetlinkMessage) + Send + 'static,
    ) -> io::Result<Self> {
        let (connection, handle, events) = rtnetlink::new_multicast_connection(NETWORK_GROUPS)?;
        let (changed, changes) = mpsc::channel(1);
        let observer = revision.observer();
        observer.start();
        let watch_events = observer.clone();
        let connection = AbortOnDropHandle::new(tokio::spawn(connection));
        let events = AbortOnDropHandle::new(tokio::spawn(observe_changes(
            events.map(|(event, _)| event.payload),
            listener,
            watch_events,
            changed,
        )));
        Ok(Self {
            handle,
            changes,
            observer,
            _connection: connection,
            _events: events,
        })
    }

    pub(super) fn handle(&self) -> &Handle {
        &self.handle
    }

    pub(super) async fn changed(&mut self) {
        if self.changes.recv().await.is_none() {
            std::future::pending().await
        }
    }

    #[cfg(feature = "flow-stack")]
    pub(super) fn drain(&mut self) {
        while self.changes.try_recv().is_ok() {}
    }
}

impl Drop for NetworkEvents {
    fn drop(&mut self) {
        self.observer.stop();
    }
}

const NETWORK_GROUPS: &[MulticastGroup] = &[
    MulticastGroup::Link,
    MulticastGroup::Ipv4Ifaddr,
    MulticastGroup::Ipv6Ifaddr,
    MulticastGroup::Ipv4Route,
    MulticastGroup::Ipv6Route,
    MulticastGroup::Ipv4Rule,
    MulticastGroup::Ipv6Rule,
];

async fn observe_changes(
    mut events: impl futures::Stream<Item = NetlinkPayload<RouteNetlinkMessage>> + Unpin,
    listener: impl Fn(&RouteNetlinkMessage),
    watch_events: NetworkObserver,
    changed: mpsc::Sender<()>,
) {
    while let Some(payload) = events.next().await {
        match payload {
            NetlinkPayload::InnerMessage(message) if network_change(&message) => {
                listener(&message);
                watch_events.advance();
                let _ = changed.try_send(());
            }
            NetlinkPayload::Overrun(_) => break,
            _ => {}
        }
    }
    watch_events.stop();
    log::warn!(
        "Linux network observation ended; automatic profiles will probe without reusing cached decisions"
    );
}

fn network_change(message: &RouteNetlinkMessage) -> bool {
    matches!(
        message,
        RouteNetlinkMessage::NewLink(_)
            | RouteNetlinkMessage::DelLink(_)
            | RouteNetlinkMessage::NewAddress(_)
            | RouteNetlinkMessage::DelAddress(_)
            | RouteNetlinkMessage::NewRoute(_)
            | RouteNetlinkMessage::DelRoute(_)
            | RouteNetlinkMessage::NewRule(_)
            | RouteNetlinkMessage::DelRule(_)
    )
}
