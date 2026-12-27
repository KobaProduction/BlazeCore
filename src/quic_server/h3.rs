use super::*;
impl QuicServices<'_> {
    pub(super) fn h3(
        self,
        config: ResolvedXhttpServerConfig,
        bindings: Bindings,
    ) -> io::Result<Handles> {
        validate(&config, &bindings.alpn)?;
        let max_requests = config
            .limits
            .request_limit_with(self.factory.resources().limits())
            .min(u32::MAX as usize) as u32;
        let quic_params = config.quic_params.clone();
        let service = self.xhttp(config)?;
        let mut endpoints = Vec::new();
        for binding in bindings.listeners() {
            endpoints.extend(self.bind_h3(binding, max_requests, quic_params.as_ref())?);
        }
        let resources = self.factory.resources();
        Ok(QuicListener::spawn(endpoints, resources, move |conn, _| {
            serve(conn, service)
        }))
    }
    fn xhttp(&self, config: ResolvedXhttpServerConfig) -> io::Result<Arc<XhttpServer>> {
        XhttpServer::new(
            config,
            self.selector,
            self.resolver,
            None,
            crate::tcp::tcp_server_handler_factory::HandlerServices::for_workers(
                self.factory,
                self.security,
            ),
        )
        .map(Arc::new)
    }
    fn bind_h3(
        &self,
        mut binding: QuicBinding,
        max_requests: u32,
        params: Option<&XhttpQuicParams>,
    ) -> io::Result<Vec<QuicListener>> {
        let resources = self.factory.resources();
        let memory = XhttpQuicParams::configure_server(
            params,
            &mut binding.config,
            max_requests,
            resources.limits(),
        );
        binding.bind_with(memory, resources, self.factory.egress(), |endpoint| {
            if let Some(params) = params {
                params.configure_listener(endpoint);
            }
        })
    }
}
fn validate(config: &ResolvedXhttpServerConfig, alpn_protocols: &[String]) -> io::Result<()> {
    if !matches!(config.http_version, XhttpVersion::Auto | XhttpVersion::H3) {
        return Err(std::io::Error::other("QUIC XHTTP requires HTTP/3"));
    }
    if alpn_protocols != ["h3"] {
        return Err(std::io::Error::other("QUIC XHTTP ALPN must be h3"));
    }
    Ok(())
}
async fn serve(connecting: quinn::Connecting, service: Arc<XhttpServer>) -> io::Result<()> {
    if let Ok(connection) = connecting.await
        && let Err(error) = service.serve_h3(connection).await
    {
        log::debug!("XHTTP H3 carrier ended: {error}");
    }
    Ok(())
}
