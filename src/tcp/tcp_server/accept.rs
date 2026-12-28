use super::*;
use crate::listener_tasks::ListenerTasks;
use crate::tcp::proxy_protocol::Trusted;
use tokio::net::TcpStream;
pub(super) struct Server {
    pub pending: Arc<crate::tcp::loopback::Pending>,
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
    fn serve_proxy(
        &self,
        tasks: &mut ListenerTasks,
        trusted: Trusted,
        admission: crate::tcp::loopback::Admission,
    ) {
        let Some(mut permit) = self.resources.try_connection(None) else {
            return;
        };
        admission.confirm();
        let handler = self.handler.clone();
        let resolver = self.resolver.clone();
        tasks.spawn(async move {
            let stream = match trusted.receive().await {
                Ok(stream) => stream,
                Err(error) => return debug!("Rejected PROXY header: {error}"),
            };
            let source = stream.source();
            if !permit.bind_peer(source.ip()) {
                return;
            }
            let result = process_stream(stream, handler, resolver, permit.resource_scope()).await;
            if let Err(error) = result {
                error!("{source:?} finished with error: {error:?}");
            }
        });
    }

    fn serve_tcp(
        &self,
        tasks: &mut ListenerTasks,
        stream: TcpStream,
        addr: SocketAddr,
        config: &ServerTcpConfig,
    ) {
        let admission = self.pending.admission(&stream, addr);
        let Some(proxy) = &config.proxy_protocol else {
            return self.serve(tasks, (stream, addr), Some(addr.ip()), |stream| {
                configure(stream, config.no_delay);
                admission.confirm();
            });
        };
        configure(&stream, config.no_delay);
        if let Some(trusted) = proxy.authorize(stream) {
            self.serve_proxy(tasks, trusted, admission);
        }
    }

    pub(super) async fn tcp(
        self,
        listener: Arc<tokio::net::TcpListener>,
        tcp_config: ServerTcpConfig,
    ) {
        let mut tasks = ListenerTasks::new(&self.resources);
        loop {
            let result = tokio::select! {
                result = listener.accept() => result,
                _ = tasks.join_next(), if !tasks.is_empty() => continue,
            };
            if let Some((stream, addr)) = accepted(result).await {
                self.serve_tcp(&mut tasks, stream, addr, &tcp_config);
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
