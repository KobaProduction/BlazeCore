use super::*;
type Handler = Arc<dyn TcpServerHandler>;
type StreamPair = (quinn::SendStream, quinn::RecvStream);
impl QuicServices<'_> {
    pub(super) async fn generic(
        self,
        bindings: Bindings,
        protocol: Protocol,
    ) -> io::Result<Handles> {
        let handlers = self.handlers(&bindings.addresses, protocol)?;
        bindings
            .start(|binding| {
                let handler = handlers[&binding.address.ip()].clone();
                self.listen(binding, handler)
            })
            .await
    }
    fn handlers(
        &self,
        addresses: &[SocketAddr],
        protocol: Protocol,
    ) -> io::Result<HashMap<IpAddr, Handler>> {
        // Construct every handler before spawning listeners so errors cannot detach tasks.
        // Share protocol state across ports and retain a handler per local IP.
        let mut handlers = HashMap::new();
        let mut services =
            HandlerServices::for_listener(self.factory, self.security, self.configured_name);
        for address in addresses {
            let ip = address.ip();
            if let std::collections::hash_map::Entry::Vacant(entry) = handlers.entry(ip) {
                let handler = create_tcp_server_handler_shared(
                    protocol.clone(),
                    self.selector,
                    self.resolver,
                    Some(ip),
                    &mut services,
                )?;
                entry.insert(Arc::from(handler));
            }
        }
        Ok(handlers)
    }
    fn listen(&self, mut binding: QuicBinding, handler: Handler) -> io::Result<Handles> {
        let resources = self.factory.resources();
        let memory = crate::resources::configure_quic_with_limits(
            &mut binding.config,
            100,
            0,
            resources.limits(),
        );
        let endpoints = binding.bind(memory, resources, self.factory.egress())?;
        let resolver = self.resolver.clone();
        Ok(QuicListener::spawn(
            endpoints,
            resources,
            move |conn, resources| async move {
                process_connection(resolver, handler, conn, &resources).await
            },
        ))
    }
}

async fn process_connection(
    resolver: Arc<dyn Resolver>,
    server_handler: Arc<dyn TcpServerHandler>,
    conn: quinn::Connecting,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<()> {
    let connection = conn.await?;
    let mut tasks = tokio::task::JoinSet::new();
    while let Some(stream) = next_stream(&connection, &mut tasks).await? {
        let limit = resources.limits().max_streams_per_connection;
        if limit.is_some_and(|max| tasks.len() >= max) {
            continue;
        }
        let peer = connection.remote_address();
        tasks.spawn(forward(
            resolver.clone(),
            server_handler.clone(),
            stream,
            peer,
            resources.clone(),
        ));
    }
    Ok(())
}
async fn next_stream(
    connection: &quinn::Connection,
    tasks: &mut tokio::task::JoinSet<()>,
) -> io::Result<Option<StreamPair>> {
    loop {
        tokio::select! {
            accepted = connection.accept_bi() => return stream_pair(accepted),
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        }
    }
}
fn stream_pair(
    accepted: Result<StreamPair, quinn::ConnectionError>,
) -> io::Result<Option<StreamPair>> {
    match accepted {
        Ok(stream) => Ok(Some(stream)),
        Err(quinn::ConnectionError::ApplicationClosed { .. }) => {
            debug!("Connection closed");
            Ok(None)
        }
        Err(e) => Err(io::Error::other(format!("quic connection error: {e}"))),
    }
}
async fn forward(
    resolver: Arc<dyn Resolver>,
    handler: Handler,
    (send, recv): StreamPair,
    peer: SocketAddr,
    resources: Arc<ResourceScope>,
) {
    let stream = QuicStream::from(send, recv).with_peer(peer);
    if let Err(e) =
        crate::tcp::tcp_server::process_stream(stream, handler, resolver, &resources).await
    {
        error!("Failed to process streams: {e}");
    }
}
