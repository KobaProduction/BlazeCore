use super::{
    Action, Plan, icmp,
    packet::{self, Header},
};
use crate::{
    atomic::AtomicU64,
    config::ValidatedConfigs,
    ip_stack::{packet::PacketBuffer, wake::Wake},
    rules::Outcome,
    tcp::chain_builder::ClientTransportFactory,
};
use blazecore_application::packet_routing::{self as application, Context, Selection};
use blazecore_domain::packet_routing::{Forward, Port};
use parking_lot::Mutex;
use std::{
    io,
    sync::{Arc, atomic::Ordering},
    time::{Duration, Instant},
};
use tokio::{
    sync::{Semaphore, mpsc},
    task::JoinSet,
};
use tokio_util::sync::CancellationToken;

pub(super) const QUEUE_PACKETS: usize = 128;
const QUEUE_BYTES: usize = 8 * 1024 * 1024;
const CONTROL_PER_SECOND: u16 = 128;

#[derive(Clone)]
pub(crate) struct PortHandle(Arc<Mutex<Option<Binding>>>);
struct Binding {
    generation: Arc<()>,
    input: mpsc::Sender<PacketBuffer>,
    output: Option<mpsc::Receiver<PacketBuffer>>,
    budget: Arc<Semaphore>,
    drops: Arc<AtomicU64>,
    wake: Option<Wake>,
}
impl std::fmt::Debug for PortHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PacketPort")
            .field("active", &self.0.lock().is_some())
            .finish()
    }
}
pub(crate) struct Attachment {
    pub(crate) input: mpsc::Sender<PacketBuffer>,
    pub(crate) output: mpsc::Receiver<PacketBuffer>,
    pub(crate) budget: Arc<Semaphore>,
    pub(crate) drops: Arc<AtomicU64>,
}
impl Attachment {
    pub(crate) fn offer(&self, packet: PacketBuffer) -> io::Result<()> {
        let Some(packet) = packet.reserve(&self.budget) else {
            self.drops.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        };
        match self.input.try_send(packet) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.drops.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(mpsc::error::TrySendError::Closed(_)) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
}

impl PortHandle {
    pub(super) fn new() -> Self {
        Self(Arc::new(Mutex::new(None)))
    }

    fn activate(&self, binding: Binding) -> io::Result<()> {
        let mut state = self.0.lock();
        if state.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "raw IP generation is already active",
            ));
        }
        *state = Some(binding);
        Ok(())
    }
    pub(crate) fn attach(&self, wake: Wake) -> io::Result<Attachment> {
        let mut state = self.0.lock();
        let binding = state.as_mut().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotConnected,
                "raw IP packet port is not active",
            )
        })?;
        let output = binding.output.take().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AlreadyExists,
                "raw IP packet port is already attached",
            )
        })?;
        binding.wake = Some(wake);
        Ok(Attachment {
            input: binding.input.clone(),
            output,
            budget: binding.budget.clone(),
            drops: binding.drops.clone(),
        })
    }
    fn notify(&self) {
        if let Some(binding) = self.0.lock().as_ref()
            && let Some(wake) = &binding.wake
        {
            wake.notify();
        }
    }
    fn deactivate(&self, generation: &Arc<()>) {
        let mut state = self.0.lock();
        if !state
            .as_ref()
            .is_some_and(|binding| Arc::ptr_eq(&binding.generation, generation))
        {
            return;
        }
        if let Some(binding) = state.take()
            && let Some(wake) = binding.wake
        {
            wake.notify();
        }
    }
}

pub(crate) struct Prepared {
    plan: Plan,
    #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
    providers: Vec<(Port, crate::wireguard::packet_provider::Prepared)>,
}
mod startup;
pub(crate) struct Running {
    generation: Arc<()>,
    cancel: CancellationToken,
    tasks: JoinSet<()>,
    handles: Vec<PortHandle>,
    core: Option<Arc<Router>>,
    #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
    providers: Vec<crate::wireguard::packet_provider::Running>,
}
impl Running {
    pub(crate) async fn stop(&mut self) {
        self.cancel.cancel();
        // Close provider plaintext receive queues before their teardown locks.
        self.tasks.shutdown().await;
        for handle in self.handles.drain(..) {
            handle.deactivate(&self.generation);
        }
        self.core.take();
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
        for provider in self.providers.drain(..) {
            provider.stop().await;
        }
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        self.cancel.cancel();
        for handle in &self.handles {
            handle.deactivate(&self.generation);
        }
    }
}

struct ControlLimit {
    since: Instant,
    available: u16,
}
impl ControlLimit {
    fn new() -> Self {
        Self {
            since: Instant::now(),
            available: CONTROL_PER_SECOND,
        }
    }
    fn admit(&mut self) -> bool {
        let now = Instant::now();
        if now.duration_since(self.since) >= Duration::from_secs(1) {
            self.since = now;
            self.available = CONTROL_PER_SECOND;
        }
        if self.available == 0 {
            return false;
        }
        self.available -= 1;
        true
    }
}

struct Router {
    routes: Option<Arc<super::live::Routes>>,
    plan: Plan,
    egress: Vec<mpsc::Sender<PacketBuffer>>,
    budget: Arc<Semaphore>,
    drops: Arc<AtomicU64>,
    control: Mutex<ControlLimit>,
}
impl Router {
    fn receive(&self, ingress: Port, packet: PacketBuffer) {
        let Ok(header) = packet::parse(&packet) else {
            self.drop_packet();
            return;
        };
        let view = self.routes.as_ref().map(|routes| routes.read());
        let context = PacketContext {
            view: view.as_deref(),
            router: self,
            ingress,
            header,
        };
        self.dispatch(context, packet);
    }

    fn dispatch(&self, context: PacketContext<'_>, mut packet: PacketBuffer) {
        let (ingress, header) = (context.ingress, context.header);
        if packet.retired() || !context.accepts_peer(&packet) {
            self.drop_packet();
            return;
        }
        match application::decide(&context) {
            Selection::Block => self.drop_packet(),
            Selection::Local => self.local_reply(ingress, &packet, header),
            Selection::Unreachable => {
                self.error(ingress, &packet, header, icmp::Error::Unreachable)
            }
            Selection::Forward(route) => {
                if let Some(binding) = context.binding(route.port, header.destination) {
                    packet.recipient = binding;
                }
                self.forward(ingress, packet, header, route);
            }
        }
    }
    fn local_reply(&self, ingress: Port, packet: &PacketBuffer, header: Header) {
        if self.control.lock().admit()
            && let Some(reply) = icmp::echo(packet, header, header.destination)
        {
            let mut reply = reply;
            reply.recipient = packet.peer.clone();
            self.output(ingress, reply);
        }
    }
    fn forward(&self, ingress: Port, packet: PacketBuffer, header: Header, route: Forward) {
        let mtu = self.plan.ports[route.port.0].mtu;
        match packet::forward(packet, header, mtu, route.decrement_hop) {
            Ok(packets) => {
                for packet in packets {
                    self.output(route.port, packet);
                }
            }
            Err((packet::Failure::HopLimit, packet)) => {
                self.error(ingress, &packet, header, icmp::Error::HopLimit)
            }
            Err((packet::Failure::Mtu(mtu), packet)) => {
                self.error(ingress, &packet, header, icmp::Error::Mtu(mtu))
            }
            Err(_) => self.drop_packet(),
        }
    }
    fn output(&self, port: Port, packet: PacketBuffer) {
        let Some(packet) = packet.reserve(&self.budget) else {
            self.drop_packet();
            return;
        };
        if self.egress[port.0].try_send(packet).is_ok() {
            self.plan.ports[port.0].handle.notify();
        } else {
            self.drop_packet();
        }
    }
    fn error(&self, ingress: Port, bytes: &PacketBuffer, header: Header, kind: icmp::Error) {
        let source = self.plan.ports[ingress.0]
            .local
            .iter()
            .copied()
            .find(|source| {
                source.is_ipv4() == header.source.is_ipv4()
                    && packet::link_local(*source) == packet::link_local(header.source)
            });
        if let Some(source) = source
            && self.control.lock().admit()
            && let Some(mut reply) = icmp::error(bytes, header, source, kind)
        {
            reply.recipient = bytes.peer.clone();
            self.output(ingress, reply);
        }
    }
    fn drop_packet(&self) {
        self.drops.fetch_add(1, Ordering::Relaxed);
    }
}

struct PacketContext<'a> {
    view: Option<&'a super::live::View>,
    router: &'a Router,
    ingress: Port,
    header: Header,
}
impl PacketContext<'_> {
    fn table(&self) -> &super::Table {
        self.view
            .map_or(&self.router.plan.table, |view| &view.table)
    }

    fn binding(
        &self,
        port: Port,
        addr: std::net::IpAddr,
    ) -> Option<crate::ip_stack::packet::PeerBinding> {
        self.view?.lookup(port, addr)
    }

    fn accepts_peer(&self, packet: &PacketBuffer) -> bool {
        self.binding(self.ingress, self.header.source)
            .is_none_or(|owner| owner.0.is_some() && owner.same_peer(&packet.peer))
    }

    fn destination_allowed(&self, port: Port) -> bool {
        if let Some(binding) = self.binding(port, self.header.destination) {
            return binding.0.is_some();
        }
        self.router.plan.ports[port.0]
            .destinations
            .iter()
            .any(|prefix| prefix.contains(self.header.destination))
    }

    fn action(&self) -> Action {
        match &self.router.plan.ports[self.ingress.0].rules {
            None => Action::Fib,
            Some(rules) => rules
                .iter()
                .find(|rule| {
                    rule.predicate
                        .evaluate(None, Some(self.header.destination), 0)
                        == Outcome::Match
                })
                .map_or(Action::Block, |rule| rule.action.clone()),
        }
    }
    fn select(&self, port: Option<Port>) -> Selection {
        port.map_or(Selection::Unreachable, |port| {
            Selection::Forward(Forward::between(
                port,
                self.router.plan.ports[self.ingress.0].kind,
                self.router.plan.ports[port.0].kind,
            ))
        })
    }
    fn fib(&self) -> Selection {
        let owned = if packet::link_local(self.header.destination) {
            self.destination_allowed(self.ingress)
                .then_some(self.ingress)
        } else {
            self.table().route(self.header.destination)
        };
        if owned.is_some_and(|port| {
            self.router.plan.ports[port.0].kind == blazecore_domain::packet_routing::Kind::Host
        }) {
            return self.select(owned);
        }
        if self.is_local() {
            Selection::Local
        } else {
            self.select(owned)
        }
    }
    fn is_local(&self) -> bool {
        self.router
            .plan
            .ports
            .iter()
            .enumerate()
            .any(|(index, port)| {
                (!packet::link_local(self.header.destination) || index == self.ingress.0)
                    && port.local.contains(&self.header.destination)
            })
    }
}
impl Context for PacketContext<'_> {
    fn authenticated_source(&self) -> bool {
        (packet::link_local(self.header.source)
            || self
                .table()
                .route(self.header.source)
                .is_none_or(|owner| owner == self.ingress))
            && self.binding(self.ingress, self.header.source).map_or_else(
                || {
                    self.router.plan.ports[self.ingress.0]
                        .sources
                        .iter()
                        .any(|prefix| prefix.contains(self.header.source))
                },
                |binding| binding.0.is_some(),
            )
    }
    fn excluded_destination(&self) -> bool {
        self.router.plan.forbidden.iter().any(|range| {
            range.contains(self.header.source) || range.contains(self.header.destination)
        })
    }
    fn select_route(&self) -> Selection {
        match self.action() {
            Action::Block => Selection::Block,
            Action::Port(port) => self.select(Some(port)),
            Action::Fib => self.fib(),
        }
    }
    fn permits_egress(&self, route: Forward) -> bool {
        if route.port != self.ingress
            && (packet::link_local(self.header.source)
                || packet::link_local(self.header.destination))
        {
            return false;
        }
        let egress = &self.router.plan.ports[route.port.0];
        let source_allowed = egress.remote_sources.is_empty()
            || egress
                .remote_sources
                .iter()
                .any(|prefix| prefix.contains(self.header.source));
        source_allowed && self.destination_allowed(route.port)
    }
}

#[cfg(test)]
mod tests;
