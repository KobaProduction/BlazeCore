use super::*;
struct UdpSession {
    send_socket: Arc<UdpAssociation>,
    cancel_token: CancellationToken,
    task: tokio::task::AbortHandle,
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.cancel_token.cancel();
        self.task.abort();
    }
}

impl UdpSession {
    fn start(
        session_id: u32,
        connection: quinn::Connection,
        client_socket: Arc<UdpAssociation>,
        parent_cancel_token: &CancellationToken,
    ) -> Self {
        // Create a child token so this session is cancelled when the parent (connection) is cancelled
        let session_cancel_token = parent_cancel_token.child_token();

        let send_socket = client_socket.clone();
        let cancel_token = session_cancel_token.clone();
        let relay = run_udp_remote_to_local_loop(
            session_id,
            connection,
            client_socket,
            session_cancel_token,
        );
        let task = spawn_relay(relay);

        Self {
            send_socket,
            cancel_token,
            task,
        }
    }
}

async fn run_udp_remote_to_local_loop(
    session_id: u32,
    connection: quinn::Connection,
    socket: Arc<UdpAssociation>,
    cancel_token: CancellationToken,
) -> std::io::Result<()> {
    let max_datagram_size = connection
        .max_datagram_size()
        .ok_or_else(|| std::io::Error::other("datagram not supported by remote endpoint"))?;

    let mut next_packet_id: u16 = 0;

    loop {
        let (payload, src_addr) = tokio::select! {
            _ = cancel_token.cancelled() => return Ok(()),
            _result = socket.recv() => _result?,
        };
        if next_packet_id % 256 == 255 {
            tokio::task::yield_now().await;
        }
        let header = Header::new(session_id, next_packet_id, &src_addr)?;
        next_packet_id = next_packet_id.wrapping_add(1);
        header.send(&connection, &payload, max_datagram_size)?;
    }
}

struct Header {
    session_id: u32,
    packet_id: u16,
    address: Vec<u8>,
    length: Box<[u8]>,
}
impl Header {
    fn new(session_id: u32, packet_id: u16, source: &NetLocation) -> io::Result<Self> {
        let address = wire_address(source).into_bytes();
        let length = encode_varint(address.len() as u64)?;
        Ok(Self {
            session_id,
            packet_id,
            address,
            length,
        })
    }
    fn size(&self) -> usize {
        8 + self.length.len() + self.address.len()
    }
    fn send(&self, connection: &quinn::Connection, payload: &[u8], limit: usize) -> io::Result<()> {
        let available = limit.saturating_sub(self.size());
        if available == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "QUIC datagram cannot fit UDP header",
            ));
        }
        if payload.len() <= available {
            let datagram = self.encode(0, 1, payload);
            return connection
                .send_datagram(datagram)
                .map_err(|e| io::Error::other(format!("Failed to send datagram: {e}")));
        }
        self.fragments(connection, payload, available)
    }
    fn fragments(
        &self,
        connection: &quinn::Connection,
        payload: &[u8],
        available: usize,
    ) -> io::Result<()> {
        let count = u8::try_from(payload.len().div_ceil(available))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "too many UDP fragments"))?;
        for (id, chunk) in payload.chunks(available).enumerate() {
            let fragment = self.encode(id as u8, count, chunk);
            connection.send_datagram(fragment).map_err(|e| {
                io::Error::other(format!("Failed to send datagram fragment {id}: {e}"))
            })?;
        }
        Ok(())
    }
    fn encode(&self, id: u8, count: u8, payload: &[u8]) -> bytes::Bytes {
        let mut datagram = BytesMut::with_capacity(self.size() + payload.len());
        datagram.extend_from_slice(&self.session_id.to_be_bytes());
        datagram.extend_from_slice(&self.packet_id.to_be_bytes());
        datagram.extend_from_slice(&[id, count]);
        datagram.extend_from_slice(&self.length);
        datagram.extend_from_slice(&self.address);
        datagram.extend_from_slice(payload);
        datagram.freeze()
    }
}

pub(super) struct UdpPacket<'a> {
    pub(super) session_id: u32,
    pub(super) packet_id: u16,
    pub(super) fragment_id: u8,
    pub(super) fragment_count: u8,
    pub(super) location: NetLocation,
    pub(super) payload: &'a [u8],
}

fn invalid() -> io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "invalid Hysteria UDP datagram",
    )
}
pub(super) fn parse_udp_packet(data: &[u8]) -> io::Result<UdpPacket<'_>> {
    if data.len() < 9 || data[7] == 0 || data[6] >= data[7] {
        return Err(invalid());
    }
    let (location, end) = address(data)?;
    Ok(UdpPacket {
        session_id: u32::from_be_bytes(data[..4].try_into().unwrap()),
        packet_id: u16::from_be_bytes(data[4..6].try_into().unwrap()),
        fragment_id: data[6],
        fragment_count: data[7],
        location,
        payload: &data[end..],
    })
}
fn address(data: &[u8]) -> io::Result<(NetLocation, usize)> {
    let length = 1usize << (data[8] >> 6);
    let encoded = data.get(8..8 + length).ok_or_else(invalid)?;
    let address_len = encoded[1..]
        .iter()
        .fold((encoded[0] & 63) as u64, |value, byte| {
            (value << 8) | *byte as u64
        });
    if address_len == 0 || address_len > 2048 {
        return Err(invalid());
    }
    let end = 8 + length + address_len as usize;
    let address = data.get(8 + length..end).ok_or_else(invalid)?;
    let location =
        NetLocation::from_authority(str::from_utf8(address).map_err(|_| invalid())?, None)?;
    Ok((location, end))
}

type Fragments = UdpFragments<(u32, u16)>;
type Sessions = FxHashMap<u32, UdpSession>;
struct Relay<'a> {
    connection: quinn::Connection,
    open_udp: OpenUdpAssociation,
    cancel: CancellationToken,
    resources: &'a ResourceScope,
    sessions: Sessions,
    fragments: Fragments,
}

pub(super) async fn run_udp_local_to_remote_loop(
    connection: quinn::Connection,
    open_udp: OpenUdpAssociation,
    cancel_token: CancellationToken,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<()> {
    Relay {
        connection,
        open_udp,
        cancel: cancel_token,
        resources,
        sessions: Sessions::default(),
        fragments: Fragments::new(),
    }
    .run()
    .await
}

impl Relay<'_> {
    async fn run(mut self) -> io::Result<()> {
        let mut cleanup = tokio::time::interval(Duration::from_secs(1));
        loop {
            consume_budget().await;
            tokio::select! {
                _ = self.cancel.cancelled() => return Ok(()),
                _ = cleanup.tick() => self.expire(),
                result = self.connection.read_datagram() => {
                    let data = result.map_err(|err| io::Error::other(format!("failed to read datagram: {err}")))?;
                    self.forward(&data);
                }
            }
        }
    }
    fn expire(&mut self) {
        self.fragments.expire();
        self.sessions
            .retain(|_, s| s.send_socket.idle_for() < Duration::from_secs(60));
    }
    fn forward(&mut self, data: &[u8]) {
        let packet = match parse_udp_packet(data) {
            Ok(packet) => packet,
            Err(e) => {
                debug!("Ignoring invalid Hysteria UDP datagram: {e}");
                return;
            }
        };
        let id = packet.session_id;
        let Some((target, payload)) = self.assemble(packet) else {
            return;
        };
        let Some(session) = self.session(id) else {
            return;
        };
        if let Err(e) = session.send_socket.send_to(payload, target) {
            error!("Failed to forward UDP payload for session {id}: {e}");
            self.sessions.remove(&id);
        }
    }
    fn assemble(&mut self, packet: UdpPacket<'_>) -> Option<(NetLocation, bytes::Bytes)> {
        match self.fragments.push(
            (packet.session_id, packet.packet_id),
            packet.fragment_count,
            packet.fragment_id,
            Some(packet.location),
            packet.payload,
        ) {
            Ok(complete) => complete,
            Err(e) => {
                debug!("Ignoring invalid Hysteria fragments: {e}");
                None
            }
        }
    }
    fn session(&mut self, id: u32) -> Option<&UdpSession> {
        let full = self
            .resources
            .limits()
            .max_udp_destinations
            .is_some_and(|limit| self.sessions.len() >= limit);
        match self.sessions.entry(id) {
            Entry::Occupied(entry) => Some(entry.into_mut()),
            Entry::Vacant(_) if full => None,
            Entry::Vacant(entry) => {
                let association = (self.open_udp)(self.connection.remote_address()).ok()?;
                let session =
                    UdpSession::start(id, self.connection.clone(), association, &self.cancel);
                Some(entry.insert(session))
            }
        }
    }
}

fn spawn_relay(
    relay: impl std::future::Future<Output = io::Result<()>> + Send + 'static,
) -> tokio::task::AbortHandle {
    tokio::spawn(async move {
        if let Err(e) = relay.await {
            error!("UDP remote-to-local write loop ended with error: {e}");
        }
    })
    .abort_handle()
}

#[cfg(test)]
mod datagram_tests {
    use super::*;

    #[test]
    fn truncated_varints_and_fragment_indices_never_panic() {
        for first in [0x00, 0x40, 0x80, 0xc0] {
            let mut packet = vec![0; 9];
            packet[7] = 1;
            packet[8] = first;
            assert!(parse_udp_packet(&packet).is_err());
        }
        check_indices();
    }
    fn check_indices() {
        let address = b"127.0.0.1:53";
        let mut packet = vec![0, 0, 0, 1, 0, 1, 0, 1, address.len() as u8];
        packet.extend_from_slice(address);
        packet.extend_from_slice(b"payload");
        assert_eq!(parse_udp_packet(&packet).unwrap().payload, b"payload");
        for len in 0..packet.len() {
            let _ = parse_udp_packet(&packet[..len]);
        }
        for count in [0, 1, 2, 255] {
            for id in 0..=255 {
                packet[6] = id;
                packet[7] = count;
                assert_eq!(parse_udp_packet(&packet).is_ok(), count != 0 && id < count);
            }
        }
    }
}
