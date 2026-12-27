use super::*;

/// A receiver exists while an obsolete, unleased session drains its last FINs.
#[derive(Clone)]
pub(super) struct Drains(watch::Sender<()>);

impl Default for Drains {
    fn default() -> Self {
        Self(watch::channel(()).0)
    }
}

impl Drains {
    pub(super) fn track(&self, network: Option<RouteNetwork>) -> Option<watch::Receiver<()>> {
        network
            .filter(|network| !network.is_current())
            .map(|_| self.0.subscribe())
    }

    pub(super) async fn connect(&self, dialer: &Arc<dyn CarrierDialer>) -> io::Result<QuicCarrier> {
        let draining = self.0.receiver_count() > 0;
        match dialer.open_quic().await {
            Err(error) if draining && crate::resources::is_exhausted(&error) => {
                // Retry only before a carrier exists, within the original setup deadline.
                self.0.closed().await;
                dialer.open_quic().await
            }
            result => result,
        }
    }
}

pub(super) async fn initialize(
    dialer: Arc<dyn CarrierDialer>,
    protocol: Protocol,
    drains: Drains,
    network: Option<&RouteNetwork>,
) -> io::Result<Generation> {
    let open = Generation::open(dialer, protocol, drains);
    match network {
        Some(network) => network.guard(open).await?,
        None => open.await,
    }
}

pub(super) async fn watch_connection(connection: quinn::Connection, network: Option<RouteNetwork>) {
    if let Some(network) = network {
        let _ = network.guard(connection.closed()).await;
    } else {
        connection.closed().await;
    }
}
