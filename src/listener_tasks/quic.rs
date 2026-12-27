use super::*;
use crate::resources::ResourceScope;
use crate::socket_util::EgressSockets;
use std::net::SocketAddr;
use tokio::task::JoinHandle;

pub(crate) struct QuicBinding {
    pub address: SocketAddr,
    pub count: usize,
    pub config: quinn::ServerConfig,
}
impl QuicBinding {
    pub(crate) fn bind(
        self,
        memory: usize,
        resources: &Arc<ResourceScope>,
        egress: &EgressSockets,
    ) -> io::Result<Vec<QuicListener>> {
        self.bind_with(memory, resources, egress, |_| {})
    }
    pub(crate) fn bind_with(
        self,
        memory: usize,
        resources: &Arc<ResourceScope>,
        egress: &EgressSockets,
        configure: impl Fn(&mut quinn::EndpointConfig),
    ) -> io::Result<Vec<QuicListener>> {
        let count = if REUSE_PORT {
            self.count
        } else {
            self.count.min(1)
        };
        (0..count)
            .map(|_| self.open(memory, resources, egress, &configure))
            .collect()
    }
    fn open(
        &self,
        memory: usize,
        resources: &Arc<ResourceScope>,
        egress: &EgressSockets,
        configure: &impl Fn(&mut quinn::EndpointConfig),
    ) -> io::Result<QuicListener> {
        let socket = egress.udp_listener(
            self.address,
            REUSE_PORT,
            Some(resources.limits().quic_socket_buffer),
        )?;
        let mut endpoint = quinn::EndpointConfig::default();
        configure(&mut endpoint);
        let (listener, released) = crate::quic_endpoint::QuicEndpoint::listen(
            endpoint,
            self.config.clone(),
            socket.into(),
            memory,
            resources.clone(),
        )?;
        Ok(track(listener, released))
    }
}
const REUSE_PORT: bool = cfg!(all(
    unix,
    not(any(target_os = "solaris", target_os = "illumos"))
));
fn track(
    listener: crate::quic_endpoint::QuicEndpoint,
    released: oneshot::Receiver<()>,
) -> QuicListener {
    let _ = QUIC_RETIREMENTS.try_with(|retirements| {
        retirements.0.lock().push(released);
    });
    QuicListener(listener)
}

pub(crate) struct QuicListener(pub crate::quic_endpoint::QuicEndpoint);

impl QuicListener {
    #[cfg(test)]
    pub fn bind_all(
        address: std::net::SocketAddr,
        config: quinn::ServerConfig,
        count: usize,
        memory_bytes: usize,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> std::io::Result<Vec<Self>> {
        QuicBinding {
            address,
            count,
            config,
        }
        .bind(memory_bytes, resources, &EgressSockets::Standalone)
    }

    pub(crate) fn spawn<F, R>(
        listeners: Vec<Self>,
        resources: &Arc<ResourceScope>,
        handler: F,
    ) -> Vec<JoinHandle<()>>
    where
        F: FnOnce(quinn::Connecting, Arc<ResourceScope>) -> R + Clone + Send + 'static,
        R: Future<Output = io::Result<()>> + Send + 'static,
    {
        listeners
            .into_iter()
            .map(|listener| tokio::spawn(listener.serve(resources.clone(), handler.clone())))
            .collect()
    }

    async fn serve<F, R>(self, resources: Arc<ResourceScope>, handler: F)
    where
        F: FnOnce(quinn::Connecting, Arc<ResourceScope>) -> R + Clone + Send + 'static,
        R: Future<Output = io::Result<()>> + Send + 'static,
    {
        let mut tasks = ListenerTasks::immediate();
        while let Some(incoming) = self.next(&mut tasks).await {
            let Some(permit) = resources.try_connection(Some(incoming.remote_address().ip()))
            else {
                incoming.refuse();
                continue;
            };
            let Some(conn) = accepted(incoming) else {
                continue;
            };
            let work = handler.clone()(conn, resources.clone());
            tasks.spawn(async move {
                let _permit = permit;
                if let Err(error) = work.await {
                    log::error!("Connection ended with error: {error}");
                }
            });
        }
    }
    async fn next(&self, tasks: &mut ListenerTasks) -> Option<crate::quic_endpoint::Incoming> {
        loop {
            tokio::select! {
                incoming = self.accept() => return incoming,
                _ = tasks.join_next(), if !tasks.is_empty() => continue,
            }
        }
    }
}
fn accepted(incoming: crate::quic_endpoint::Incoming) -> Option<quinn::Connecting> {
    match incoming.accept() {
        Ok(conn) => Some(conn),
        Err(error) => {
            log::debug!("QUIC accept failed: {error}");
            None
        }
    }
}

impl std::ops::Deref for QuicListener {
    type Target = crate::quic_endpoint::QuicEndpoint;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for QuicListener {
    fn drop(&mut self) {
        // Old reuse-port sockets must not keep serving a previous QUIC generation.
        self.0.close(0u32.into(), b"server listener stopped");
    }
}
