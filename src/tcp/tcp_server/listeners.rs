use super::*;
use crate::socket_util::EgressSockets;
use std::collections::HashSet;
struct Preparation<'a> {
    previous: &'a TcpListeners,
    retiring_http: &'a [SocketAddr],
    egress: &'a EgressSockets,
    seen: HashSet<SocketAddr>,
}
fn overlaps(bound: SocketAddr, address: SocketAddr) -> bool {
    let bound_ip = bound.ip().to_canonical();
    let requested_ip = address.ip().to_canonical();
    bound.port() == address.port()
        && (bound_ip == requested_ip || bound_ip.is_unspecified() || requested_ip.is_unspecified())
}

pub(super) fn check_unique(
    seen: &mut HashSet<SocketAddr>,
    address: SocketAddr,
) -> std::io::Result<()> {
    if address.port() != 0 && !seen.insert(address) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            format!("duplicate TCP listener at {address}"),
        ));
    }
    Ok(())
}

impl Preparation<'_> {
    fn retiring(&self, address: SocketAddr) -> bool {
        let automatic_addresses = self
            .previous
            .automatic_sockets
            .iter()
            .filter_map(Weak::upgrade)
            .filter_map(|listener| listener.local_addr().ok());
        self.previous
            .sockets
            .values()
            .filter_map(|listener| listener.local_addr().ok())
            .chain(automatic_addresses)
            .chain(self.retiring_http.iter().copied())
            .any(|bound| overlaps(bound, address))
    }
    fn reserve(&mut self, next: &mut TcpListeners, address: SocketAddr) -> std::io::Result<()> {
        if address.port() == 0 {
            return Ok(());
        }
        check_unique(&mut self.seen, address)?;
        if let Some(listener) = self.previous.sockets.get(&address) {
            next.sockets.insert(address, listener.clone());
        } else if !self.retiring(address) {
            // SO_REUSEADDR may permit overlapping binds before the old socket retires.
            next.bind_with_egress(address, self.egress)?;
        }
        Ok(())
    }
    fn prepare(&mut self, next: &mut TcpListeners, config: &ResolvedConfig) -> std::io::Result<()> {
        let ResolvedConfig::Server(server) = config else {
            return Ok(());
        };
        if server.transport != Transport::Tcp {
            return Ok(());
        }
        let BindLocation::Address(addresses) = &server.bind_location else {
            return Ok(());
        };
        for address in addresses.iter() {
            for address in address.to_socket_addrs_for(self.egress)? {
                self.reserve(next, address)?;
            }
        }
        Ok(())
    }
}

impl TcpListeners {
    #[cfg(test)]
    pub(crate) fn prepare(
        configs: &[ResolvedConfig],
        previous: &Self,
        retiring_http: &[SocketAddr],
    ) -> std::io::Result<Self> {
        Self::prepare_with_egress(
            configs,
            previous,
            retiring_http,
            &crate::socket_util::EgressSockets::Standalone,
        )
    }

    pub(crate) fn prepare_with_egress(
        configs: &[ResolvedConfig],
        previous: &Self,
        retiring_http: &[SocketAddr],
        egress: &crate::socket_util::EgressSockets,
    ) -> std::io::Result<Self> {
        let mut next = Self::default();
        next.defer_admission();
        let mut preparation = Preparation {
            previous,
            retiring_http,
            egress,
            seen: HashSet::new(),
        };
        for config in configs {
            preparation.prepare(&mut next, config)?;
        }
        Ok(next)
    }

    pub(crate) fn retain_shared(&mut self, next: &Self) {
        self.sockets.retain(|address, listener| {
            next.sockets
                .get(address)
                .is_some_and(|next| Arc::ptr_eq(listener, next))
        });
    }

    /// Gates subsequently started listeners without affecting already draining flows.
    pub(crate) fn defer_admission(&mut self) {
        self.admission = Some(tokio_util::sync::CancellationToken::new());
    }

    pub(crate) fn activate(&self) {
        if let Some(admission) = &self.admission {
            admission.cancel();
        }
    }

    #[cfg(test)]
    pub(super) fn bind(
        &mut self,
        address: SocketAddr,
    ) -> std::io::Result<Arc<tokio::net::TcpListener>> {
        self.bind_with_egress(address, &crate::socket_util::EgressSockets::Standalone)
    }

    pub(super) fn bind_with_egress(
        &mut self,
        address: SocketAddr,
        egress: &crate::socket_util::EgressSockets,
    ) -> std::io::Result<Arc<tokio::net::TcpListener>> {
        if let Some(listener) = self.sockets.get(&address) {
            return Ok(listener.clone());
        }
        let listener = Arc::new(egress.tcp_listener(address, 4096, None)?);
        if address.port() != 0 {
            self.sockets.insert(address, listener.clone());
        } else {
            self.automatic_sockets
                .retain(|listener| listener.strong_count() > 0);
            self.automatic_sockets.push(Arc::downgrade(&listener));
        }
        Ok(listener)
    }
}
