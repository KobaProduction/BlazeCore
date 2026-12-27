use super::*;
use crate::listener_tasks::ListenerTasks;
pub(super) struct Server {
    pub resolver: Arc<dyn Resolver>,
    pub handler: Arc<dyn TcpServerHandler>,
    pub resources: Arc<ResourceScope>,
}

fn configure(stream: &tokio::net::TcpStream, no_delay: bool) {
    if let Err(e) = set_tcp_keepalive(
        stream,
        std::time::Duration::from_secs(300),
        std::time::Duration::from_secs(60),
    ) {
        error!("Failed to set TCP keepalive: {e}");
    }

    if no_delay && let Err(e) = stream.set_nodelay(true) {
        error!("Failed to set TCP nodelay: {e}");
    }
}
async fn accepted<T>(accepted: std::io::Result<T>) -> Option<T> {
    match accepted {
        Ok(value) => Some(value),
        Err(e) => {
            error!("Accept failed: {e}");
            tokio::time::sleep(Duration::from_millis(100)).await;
            None
        }
    }
}
impl Server {
    fn serve<AS: AsyncStream + 'static>(
        &self,
        tasks: &mut ListenerTasks,
        accepted: (AS, impl std::fmt::Debug + Send + 'static),
        peer: Option<IpAddr>,
        configure: impl FnOnce(&AS),
    ) {
        let Some(permit) = self.resources.try_connection(peer) else {
            return;
        };
        let (stream, addr) = accepted;
        configure(&stream);
        let handler = self.handler.clone();
        let resolver = self.resolver.clone();
        tasks.spawn(async move {
            let result = process_stream(stream, handler, resolver, permit.resource_scope()).await;
            match result {
                Ok(()) => debug!("{addr:?} finished successfully"),
                Err(e) => error!("{addr:?} finished with error: {e:?}"),
            }
        });
    }
    pub(super) async fn tcp(self, listener: Arc<tokio::net::TcpListener>, tcp_config: TcpConfig) {
        let mut tasks = ListenerTasks::new(&self.resources);
        loop {
            let result = tokio::select! {
                result = listener.accept() => result,
                _ = tasks.join_next(), if !tasks.is_empty() => continue,
            };
            if let Some((stream, addr)) = accepted(result).await {
                self.serve(&mut tasks, (stream, addr), Some(addr.ip()), |stream| {
                    configure(stream, tcp_config.no_delay)
                });
            }
        }
    }
    #[cfg(unix)]
    pub(super) async fn unix(self, listener: tokio::net::UnixListener) {
        let mut tasks = ListenerTasks::new(&self.resources);
        loop {
            let result = tokio::select! {
                result = listener.accept() => result,
                _ = tasks.join_next(), if !tasks.is_empty() => continue,
            };
            if let Some((stream, addr)) = accepted(result).await {
                self.serve(&mut tasks, (stream, addr), None, |_| {});
            }
        }
    }
}
