use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

use awgtun::{
    amnezia::Amnezia3Config,
    noise::{
        Packet, PacketClassifier, Tunn, TunnResult, handshake::parse_handshake_anon,
        rate_limiter::RateLimiter,
    },
    x25519::{PublicKey, StaticSecret},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use ipnetwork::IpNetwork;
use tokio::time::{MissedTickBehavior, interval};

use super::{
    MAX_DATAGRAM, PeerSettings,
    io::{Factory, IpSink, UdpSender},
    peer_refresh::PeerEndpointUpdate,
};
use crate::atomic::AtomicU64;

const HANDSHAKE_RATE_LIMIT: u64 = 100;

pub(super) enum Update {
    Endpoints(Vec<PeerEndpointUpdate>),
    #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
    Peers(
        super::backend::Delta,
        tokio::sync::oneshot::Sender<Result<(), super::live::Error>>,
    ),
}

struct Session {
    meter: Option<Arc<super::traffic::PeerMeter>>,
    observed: (usize, usize),
    index: u32,
    public_key: [u8; 32],
    allowed_ips: Vec<IpNetwork>,
    endpoint: Option<SocketAddr>,
    tunnel: Tunn,
}

impl Session {
    fn observe(&mut self, allowed: bool) {
        if let Some(meter) = &self.meter {
            let (tx, rx) = self.tunnel.data_bytes();
            let (old_tx, old_rx) = self.observed;
            self.observed = (tx, rx);
            let accepted = if allowed { rx.wrapping_sub(old_rx) } else { 0 };
            meter.record(accepted, tx.wrapping_sub(old_tx));
        }
    }

    fn allows(&self, address: IpAddr) -> bool {
        self.allowed_ips
            .iter()
            .any(|network| network.contains(address))
    }

    fn update_endpoint(&mut self, source: SocketAddr) {
        if self.endpoint != Some(source) {
            self.endpoint = Some(source);
            self.tunnel.reset_udp_window();
        }
    }
}

pub(super) struct Device {
    config: Amnezia3Config,
    secret: StaticSecret,
    public: PublicKey,
    limiter: Arc<RateLimiter>,
    by_key: HashMap<[u8; 32], usize>,
    by_index: HashMap<u32, usize>,
    sessions: Vec<Session>,
}

struct Outputs {
    sender: UdpSender,
    sink: IpSink,
}
impl Outputs {
    fn new(sender: UdpSender, sink: IpSink) -> Self {
        Self { sender, sink }
    }
}
fn periodic(period: Duration) -> tokio::time::Interval {
    let mut timer = interval(period);
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    timer
}

impl Device {
    pub fn new(
        config: Amnezia3Config,
        secret: [u8; 32],
        peers: Vec<PeerSettings>,
    ) -> io::Result<Self> {
        let secret = StaticSecret::from(secret);
        let public = PublicKey::from(&secret);
        let limiter = Arc::new(RateLimiter::new(&public, HANDSHAKE_RATE_LIMIT));
        let mut device = Self {
            config,
            secret,
            public,
            limiter,
            by_key: HashMap::with_capacity(peers.len()),
            by_index: HashMap::with_capacity(peers.len()),
            sessions: Vec::new(),
        };
        device.sessions = device.prepare_sessions(peers)?;
        device.reindex();
        Ok(device)
    }

    fn prepare_sessions(&self, peers: Vec<PeerSettings>) -> io::Result<Vec<Session>> {
        // The provider reserves the low eight bits for per-peer session indices.
        if self.by_index.len() + peers.len() >= 1 << 24 {
            return Err(io::Error::other("too many AmneziaWG peers"));
        }
        let mut allocated = HashSet::new();
        let mut sessions = Vec::with_capacity(peers.len());
        for peer in peers {
            let index = self.session_index(&mut allocated);
            let tunnel = self.tunnel(&peer, index)?;
            sessions.push(Session {
                meter: peer.meter,
                observed: (0, 0),
                index,
                public_key: peer.public_key.0,
                allowed_ips: peer.allowed_ips,
                endpoint: peer.endpoint,
                tunnel,
            });
        }
        Ok(sessions)
    }

    fn session_index(&self, allocated: &mut HashSet<u32>) -> u32 {
        loop {
            let index = rand::random::<u32>() >> 8;
            if !self.by_index.contains_key(&index) && allocated.insert(index) {
                return index;
            }
        }
    }

    fn reindex(&mut self) {
        self.by_key.clear();
        self.by_index.clear();
        for (position, session) in self.sessions.iter().enumerate() {
            self.by_key.insert(session.public_key, position);
            self.by_index.insert(session.index, position);
        }
    }

    #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
    fn change_peers(&mut self, delta: super::backend::Delta) -> Result<(), super::live::Error> {
        use super::live::Error;
        let staged = self
            .prepare_sessions(delta.add)
            .map_err(|_| Error::Invalid)?;
        if !(delta.valid)() {
            return Err(Error::Stale);
        }
        // No await or fallible work between removing old sessions and publishing
        // both indexes. Kept sessions retain their indices and roaming state.
        self.sessions
            .retain(|session| !delta.remove.contains(&session.public_key));
        self.sessions.extend(staged);
        self.reindex();
        Ok(())
    }

    fn tunnel(&self, peer: &PeerSettings, index: u32) -> io::Result<Tunn> {
        Tunn::new_with_amnezia3(
            self.secret.clone(),
            PublicKey::from(peer.public_key.0),
            peer.preshared_key.as_ref().map(|key| key.0),
            peer.keepalive,
            index,
            Some(self.limiter.clone()),
            self.config.clone(),
        )
        .map_err(|_| io::Error::other("invalid AmneziaWG provider configuration"))
    }

    pub async fn run(
        mut self,
        name: &str,
        udp: Factory,
        ip: super::backend::IpPair,
        mut updates: tokio::sync::mpsc::Receiver<Update>,
    ) -> io::Result<()> {
        let (sender, mut receiver) = udp.into_pair();
        let mut source = ip.source;
        let outputs = Outputs::new(sender, ip.sink);
        // An additional byte lets the direct socket detect oversized datagrams.
        let mut input = [0; MAX_DATAGRAM + 1];
        let mut output = [0; MAX_DATAGRAM];
        let mut ticks = periodic(Duration::from_millis(250));
        let mut report = periodic(Duration::from_secs(60));
        loop {
            tokio::select! {
                received = receiver.recv_datagram(&mut input) => {
                    self.handle_datagram(received?, &mut input, &mut output, &outputs).await?;
                }
                packet = source.receiver.recv() => self.send_packet(packet, &mut output, &outputs).await?,
                Some(update) = updates.recv() => self.apply_update(update),
                _ = ticks.tick() => self.tick(&mut output, &outputs.sender, &outputs.sink.drops).await,
                _ = report.tick() => self.report(name),
            }
        }
    }
    fn apply_update(&mut self, update: Update) {
        match update {
            Update::Endpoints(items) => self.update_endpoints(items),
            #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
            Update::Peers(delta, reply) => {
                let _ = reply.send(self.change_peers(delta));
            }
        }
    }

    async fn send_packet(
        &mut self,
        packet: Option<crate::ip_stack::packet::PacketBuffer>,
        output: &mut [u8],
        outputs: &Outputs,
    ) -> io::Result<()> {
        let packet = packet.ok_or(io::ErrorKind::BrokenPipe)?;
        // Peer changes and route selection run on this same device task.
        #[cfg(any(test, feature = "flow-stack", not(target_os = "linux")))]
        if packet.peer.retired() {
            outputs.sink.drops.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        self.send(&packet, output, &outputs.sender, &outputs.sink)
            .await;
        Ok(())
    }
    async fn handle_datagram(
        &mut self,
        received: (usize, SocketAddr),
        input: &mut [u8],
        output: &mut [u8],
        outputs: &Outputs,
    ) -> io::Result<()> {
        let (length, address) = received;
        if length > MAX_DATAGRAM {
            outputs.sink.drops.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        self.receive(&mut input[..length], address, output, outputs)
            .await
    }
    fn update_endpoints(&mut self, updates: Vec<PeerEndpointUpdate>) {
        for update in updates {
            if let Some(&peer) = self.by_key.get(&update.key) {
                self.sessions[peer].update_endpoint(update.endpoint);
            }
        }
    }

    fn peer_index(&self, packet: &Packet<'_>) -> Option<usize> {
        let receiver_index = match packet {
            Packet::HandshakeInit(init) => {
                let peer = parse_handshake_anon(&self.secret, &self.public, init).ok()?;
                return self.by_key.get(&peer.peer_static_public).copied();
            }
            Packet::HandshakeResponse(response) => response.receiver_idx,
            Packet::PacketCookieReply(cookie) => cookie.receiver_idx,
            Packet::PacketData(data) => data.receiver_idx,
        };
        self.by_index.get(&(receiver_index >> 8)).copied()
    }

    async fn receive(
        &mut self,
        datagram: &mut [u8],
        address: SocketAddr,
        output: &mut [u8],
        outputs: &Outputs,
    ) -> io::Result<()> {
        let verified = PacketClassifier::from_config(&self.config).verify_datagram(
            &self.limiter,
            address.ip(),
            datagram,
            output,
            self.config.disable_cookies,
        );
        let packet = match verified {
            Ok(packet) => packet,
            Err(TunnResult::WriteToNetwork(reply)) => {
                send_datagram(&outputs.sender, reply, address, &outputs.sink.drops).await;
                return Ok(());
            }
            Err(_) => return Ok(()),
        };
        self.dispatch(packet, address, output, outputs).await
    }
    async fn dispatch(
        &mut self,
        packet: Packet<'_>,
        address: SocketAddr,
        output: &mut [u8],
        outputs: &Outputs,
    ) -> io::Result<()> {
        let Some(index) = self.peer_index(&packet) else {
            return Ok(());
        };
        let session = &mut self.sessions[index];
        if !outputs.sender.supports_roaming() && session.endpoint != Some(address) {
            return Ok(());
        }
        session.receive(packet, address, output, outputs).await
    }
    async fn send(&mut self, packet: &[u8], output: &mut [u8], sender: &UdpSender, sink: &IpSink) {
        let Some((session, address)) = self.route(packet, sink.mtu) else {
            sink.drops.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let result = session.tunnel.encapsulate(packet, output);
        session
            .send_result(result, address, sender, &sink.drops)
            .await;
    }

    fn route(&mut self, packet: &[u8], mtu: u16) -> Option<(&mut Session, SocketAddr)> {
        if packet.len() > usize::from(mtu) {
            return None;
        }
        let destination = Tunn::dst_address(packet)?;
        let session = self
            .sessions
            .iter_mut()
            .find(|session| session.allows(destination))?;
        let address = session.endpoint?;
        Some((session, address))
    }

    async fn tick(&mut self, output: &mut [u8], sender: &UdpSender, drops: &AtomicU64) {
        self.limiter.reset_count();
        for session in &mut self.sessions {
            tokio::task::consume_budget().await;
            if let Some(address) = session.endpoint {
                let result = session.tunnel.update_timers(output);
                if let TunnResult::WriteToNetwork(packet) = result {
                    session
                        .send_result(TunnResult::WriteToNetwork(packet), address, sender, drops)
                        .await;
                }
            }
        }
    }

    fn report(&self, name: &str) {
        for session in &self.sessions {
            let (age, tx_bytes, rx_bytes, _, _) = session.tunnel.stats();
            log::info!(
                "WireGuard endpoint {name} peer={} handshake_age={age:?} rx_bytes={rx_bytes} tx_bytes={tx_bytes}",
                STANDARD.encode(session.public_key),
            );
        }
    }
}

impl Session {
    async fn receive(
        &mut self,
        packet: Packet<'_>,
        address: SocketAddr,
        output: &mut [u8],
        outputs: &Outputs,
    ) -> io::Result<()> {
        // A cookie reply is not proof of the peer's static identity or session key.
        let cookie = matches!(packet, Packet::PacketCookieReply(_));
        let result = self.tunnel.handle_verified_packet(packet, output);
        let accepted = self.accept(result, cookie, address, outputs).await?;
        self.observe(accepted);
        if accepted {
            self.update_endpoint(address);
            self.flush(output, address, &outputs.sender, &outputs.sink.drops)
                .await;
        }
        Ok(())
    }
    async fn accept(
        &mut self,
        result: TunnResult<'_>,
        cookie: bool,
        address: SocketAddr,
        outputs: &Outputs,
    ) -> io::Result<bool> {
        let Outputs { sender, sink } = outputs;
        Ok(match result {
            TunnResult::Done => !cookie,
            TunnResult::Err(_) => false,
            TunnResult::WriteToNetwork(response) => {
                send_datagram(sender, response, address, &sink.drops).await;
                true
            }
            TunnResult::WriteToTunnelV4(packet, source) => {
                self.deliver(packet, source.into(), sink)?
            }
            TunnResult::WriteToTunnelV6(packet, source) => {
                self.deliver(packet, source.into(), sink)?
            }
        })
    }
    fn deliver(&self, packet: &[u8], source: IpAddr, sink: &IpSink) -> io::Result<bool> {
        if !self.allows(source) {
            sink.drops.fetch_add(1, Ordering::Relaxed);
            return Ok(false);
        }
        sink.send_datagram(packet, self.meter.as_deref())?;
        Ok(true)
    }

    async fn flush(
        &mut self,
        output: &mut [u8],
        address: SocketAddr,
        sender: &UdpSender,
        drops: &AtomicU64,
    ) {
        while let TunnResult::WriteToNetwork(packet) = self.tunnel.decapsulate(None, &[], output) {
            self.send_result(TunnResult::WriteToNetwork(packet), address, sender, drops)
                .await;
        }
    }

    async fn send_result(
        &mut self,
        result: TunnResult<'_>,
        address: SocketAddr,
        sender: &UdpSender,
        drops: &AtomicU64,
    ) {
        self.observe(true);
        match result {
            TunnResult::WriteToNetwork(packet) => {
                while let Some(prelude) = self.tunnel.poll_outgoing_packet() {
                    send_datagram(sender, &prelude, address, drops).await;
                }
                send_datagram(sender, packet, address, drops).await;
            }
            TunnResult::Err(_) => {
                drops.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }
}

async fn send_datagram(sender: &UdpSender, packet: &[u8], address: SocketAddr, drops: &AtomicU64) {
    if let Err(error) = sender.send_datagram(packet, address).await {
        drops.fetch_add(1, Ordering::Relaxed);
        log::trace!("AmneziaWG datagram send failed: {error}");
    }
}

#[cfg(test)]
mod tests;
