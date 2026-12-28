//! A TCP connect can finish while the connection is still in a shared
//! listener's backlog. Send no bytes until this generation has accepted it.
use parking_lot::Mutex;
use std::collections::{HashMap, hash_map::Entry};
use std::io;
use std::net::SocketAddr;
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::oneshot;

type Endpoints = (SocketAddr, SocketAddr);
type Registrations = HashMap<Endpoints, Option<oneshot::Sender<()>>>;

#[cfg(test)]
mod tests;

#[derive(Default)]
pub(crate) struct Pending {
    entries: Mutex<Registrations>,
}

impl std::fmt::Debug for Pending {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pending").finish_non_exhaustive()
    }
}

pub(super) struct Admission(Option<oneshot::Sender<()>>);

impl Admission {
    pub(super) fn confirm(self) {
        if let Some(sender) = self.0 {
            let _ = sender.send(());
        }
    }
}

struct Ticket<'a> {
    pending: &'a Pending,
    endpoints: Endpoints,
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        self.pending.entries.lock().remove(&self.endpoints);
    }
}

impl Pending {
    pub(crate) async fn connect(
        &self,
        socket: TcpSocket,
        address: SocketAddr,
    ) -> io::Result<TcpStream> {
        let endpoints = (socket.local_addr()?, address);
        let (_ticket, accepted) = self.register(endpoints)?;
        let socket = socket.connect(address).await?;
        accepted
            .await
            .map_err(|_| io::ErrorKind::ConnectionRefused)?;
        Ok(socket)
    }

    fn register(&self, endpoints: Endpoints) -> io::Result<(Ticket<'_>, oneshot::Receiver<()>)> {
        let mut entries = self.entries.lock();
        let Entry::Vacant(slot) = entries.entry(endpoints) else {
            return Err(io::ErrorKind::AddrInUse.into());
        };
        let (sender, accepted) = oneshot::channel();
        slot.insert(Some(sender));
        Ok((
            Ticket {
                pending: self,
                endpoints,
            },
            accepted,
        ))
    }

    pub(super) fn admission(&self, stream: &TcpStream, peer: SocketAddr) -> Admission {
        if !peer.ip().is_loopback() {
            return Admission(None);
        }
        let sender = stream.local_addr().ok().and_then(|local| {
            // Reserve the tuple until the dialing future drops its ticket.
            self.entries.lock().get_mut(&(peer, local))?.take()
        });
        Admission(sender)
    }
}
