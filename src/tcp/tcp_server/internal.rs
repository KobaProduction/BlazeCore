//! Prepared from the current configuration only, including during rollback.
use super::*;
use crate::tcp::tcp_server_handler_factory::{HandlerServices, ServerSecurity};
use std::io;

struct Child {
    config: ResolvedServerConfig,
    resolver: Arc<dyn Resolver>,
}

#[derive(Default)]
pub(crate) struct InternalInbounds {
    owners: HashMap<String, Vec<Child>>,
    pending: Arc<crate::tcp::loopback::Pending>,
}

impl InternalInbounds {
    pub(crate) fn prepare_listeners(
        configs: &[ResolvedConfig],
        dns: &mut crate::dns::DnsRegistry,
    ) -> Self {
        let servers = configs.iter().filter_map(|config| match config {
            ResolvedConfig::Server(server) => Some(server),
            _ => None,
        });
        Self::prepare(servers, dns)
    }

    pub(crate) fn is_child(server: &ResolvedServerConfig) -> bool {
        matches!(server.bind_location, BindLocation::Internal { .. })
    }

    pub(crate) fn prepare<'a>(
        servers: impl Iterator<Item = &'a ResolvedServerConfig>,
        dns: &mut crate::dns::DnsRegistry,
    ) -> Self {
        let mut internal = Self::default();
        for server in servers {
            let BindLocation::Internal { owner } = &server.bind_location else {
                continue;
            };
            let child = Child {
                config: server.clone(),
                resolver: dns.get_for_server(server.dns.as_ref()),
            };
            internal
                .owners
                .entry(owner.clone())
                .or_default()
                .push(child);
        }
        internal
    }

    pub(super) fn services(
        &mut self,
        owner: Option<&str>,
        factory: &ClientTransportFactory<'_>,
        security: &ServerSecurity,
    ) -> io::Result<HandlerServices> {
        let mut services = HandlerServices::for_listener(factory, security, owner);
        services.pending = self.pending.clone();
        if let Some(children) = owner.and_then(|name| self.owners.remove(name)) {
            for child in children {
                child.install(&mut services, factory, security)?;
            }
        }
        Ok(services)
    }
}

impl Child {
    fn install(
        self,
        parent: &mut HandlerServices,
        factory: &ClientTransportFactory<'_>,
        security: &ServerSecurity,
    ) -> io::Result<()> {
        let selector = startup::selector(&self.config, &self.resolver, factory)?;
        let name = self
            .config
            .name
            .ok_or_else(|| io::Error::other("unnamed internal inbound"))?;
        let services = HandlerServices::for_listener(factory, security, Some(&name));
        parent.add_internal(
            name,
            self.config.protocol,
            &selector,
            &self.resolver,
            services,
        )
    }
}
