use super::*;
use crate::{http_router::Target, xhttp::XhttpServer};

pub(super) enum Service {
    Tls(Arc<TlsServerHandler>),
    Http(XhttpServer),
}

impl HandlerServices {
    pub(crate) fn add_internal(
        &mut self,
        name: String,
        protocol: Protocol,
        selector: &Arc<ClientProxySelector>,
        resolver: &Arc<dyn Resolver>,
        mut child: Self,
    ) -> io::Result<()> {
        let routes = Routing {
            selector,
            resolver,
            bind_ip: None,
        };
        child.lifetime = self.lifetime.clone();
        let service = match protocol {
            Protocol::Tls { .. } => routes.internal_tls(protocol, &mut child)?,
            Protocol::Xhttp(config) => {
                let server = XhttpServer::new(*config, selector, resolver, None, child)?;
                Service::Http(server)
            }
            _ => return Err(invalid("unsupported internal protocol")),
        };
        if self.internal.insert(name, service).is_some() {
            return Err(invalid("duplicate internal inbound"));
        }
        Ok(())
    }

    pub(super) fn passthrough(&self, mut target: Target) -> io::Result<TlsServerTarget> {
        target.lifetime = self.lifetime.clone();
        if !target.is_internal() {
            target.pending = Some(self.pending.clone());
            return Ok(TlsServerTarget::Passthrough(target));
        }
        let Some(Service::Tls(handler)) = self.internal.get(&target.inbound) else {
            return Err(invalid("unresolved internal TLS target"));
        };
        Ok(TlsServerTarget::Internal {
            handler: handler.clone(),
            lifetime: target.lifetime,
        })
    }

    pub(super) fn bind_http(&self, target: &mut Target) -> io::Result<()> {
        target.lifetime = self.lifetime.clone();
        if target.is_internal() {
            let Some(Service::Http(server)) = self.internal.get(&target.inbound) else {
                return Err(invalid("unresolved internal XHTTP target"));
            };
            target.bind_http(server.clone());
        } else {
            target.pending = Some(self.pending.clone());
        }
        Ok(())
    }
}

impl Routing<'_> {
    fn internal_tls(
        self,
        protocol: Protocol,
        services: &mut HandlerServices,
    ) -> io::Result<Service> {
        let mut scope = ServiceScope {
            services,
            path: Vec::new(),
        };
        Ok(Service::Tls(Arc::new(self.tls(protocol, &mut scope)?)))
    }
}
