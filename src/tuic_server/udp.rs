use super::*;
use crate::tuic_packet::Header;
type UdpSessionMap = Arc<UdpState>;

pub(super) struct UdpState {
    resources: Arc<ResourceScope>,
    open_udp: OpenUdpAssociation,
    sessions: DashMap<u16, Arc<UdpSession>>,
    fragments: parking_lot::Mutex<UdpFragments<(u16, u16)>>,
    slots: Arc<crate::resources::Budget>,
}

impl UdpState {
    pub(super) fn new(resources: &Arc<ResourceScope>, open_udp: OpenUdpAssociation) -> Self {
        Self {
            resources: resources.clone(),
            open_udp,
            sessions: DashMap::new(),
            fragments: parking_lot::Mutex::new(UdpFragments::new()),
            slots: Arc::new(crate::resources::Budget::new(
                resources.limits().max_udp_destinations,
            )),
        }
    }
}

struct UdpSession {
    send_socket: Arc<UdpAssociation>,
    // Cancellation token for this session's background task
    cancel_token: CancellationToken,
    task: Option<tokio::task::AbortHandle>,
    _permit: Option<crate::resources::BudgetPermit>,
}

impl Drop for UdpSession {
    fn drop(&mut self) {
        self.cancel_token.cancel();
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

struct ReplyRoute {
    assoc_id: u16,
    connection: quinn::Connection,
    stream: bool,
    cancel: CancellationToken,
}
impl UdpSession {
    fn start(
        route: ReplyRoute,
        socket: Arc<UdpAssociation>,
        permit: crate::resources::BudgetPermit,
    ) -> Self {
        let cancel_token = route.cancel.clone();
        let send_socket = socket.clone();
        let task = tokio::spawn(async move {
            if let Err(e) = route.run(socket).await {
                error!("UDP remote-to-local write loop ended with error: {e}");
            }
        });
        Self {
            send_socket,
            cancel_token,
            task: Some(task.abort_handle()),
            _permit: Some(permit),
        }
    }
}
impl ReplyRoute {
    fn datagram_limit(&self) -> io::Result<Option<usize>> {
        if self.stream {
            return Ok(None);
        }
        self.connection
            .max_datagram_size()
            .map(Some)
            .ok_or_else(|| io::Error::other("datagram not supported by remote endpoint"))
    }
    async fn run(self, socket: Arc<UdpAssociation>) -> io::Result<()> {
        let max = self.datagram_limit()?;
        let mut packet_id = 0u16;
        loop {
            let (payload, source) = tokio::select! {
                _ = self.cancel.cancelled() => return Ok(()),
                result = socket.recv() => result?,
            };
            if packet_id % 256 == 255 {
                tokio::task::yield_now().await
            }
            let header = Header {
                assoc_id: self.assoc_id,
                packet_id,
                address: serialize_address(&source),
            };
            self.send(header, &payload, max).await?;
            packet_id = packet_id.wrapping_add(1);
        }
    }
    async fn send(&self, header: Header, payload: &[u8], max: Option<usize>) -> io::Result<()> {
        if let Some(limit) = max {
            return header.send(&self.connection, payload, limit);
        }
        let mut stream = self.connection.open_uni().await?;
        write_all(&mut stream, &header.encode(0, 1, payload)).await?;
        stream.finish()?;
        Ok(())
    }
}

impl UdpState {
    fn expire(&self) {
        self.fragments.lock().expire();
        self.sessions.retain(|assoc_id, session| {
            if session.send_socket.idle_for() <= IDLE_TIMEOUT {
                return true;
            }
            session.cancel_token.cancel();
            debug!("Removing inactive UDP session {assoc_id}");
            false
        });
    }

    async fn cleanup(self: Arc<Self>, cancel: CancellationToken) {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = interval.tick() => self.expire(),
            }
        }
    }

    fn dissociate(&self, assoc_id: u16) {
        if let Some((_, session)) = self.sessions.remove(&assoc_id) {
            session.cancel_token.cancel();
        }
    }

    fn reassemble(&self, packet: UdpPacket<'_>) -> io::Result<Option<(NetLocation, bytes::Bytes)>> {
        self.fragments.lock().push(
            (packet.assoc_id, packet.packet_id),
            packet.frag_total,
            packet.frag_id,
            packet.remote_location,
            packet.payload_fragment,
        )
    }

    fn session(
        &self,
        connection: &quinn::Connection,
        assoc_id: u16,
        stream: bool,
        cancel: &CancellationToken,
    ) -> io::Result<Option<Arc<UdpSession>>> {
        if let Some(session) = self.sessions.get(&assoc_id) {
            return Ok(Some(session.value().clone()));
        }
        if self
            .resources
            .limits()
            .max_udp_destinations
            .is_some_and(|limit| self.sessions.len() >= limit)
        {
            return Ok(None);
        }
        let route = ReplyRoute {
            assoc_id,
            connection: connection.clone(),
            stream,
            cancel: cancel.child_token(),
        };
        self.open(route).map(Some)
    }
    fn open(&self, route: ReplyRoute) -> io::Result<Arc<UdpSession>> {
        let permit = self.slots.acquire(1).ok_or_else(|| {
            io::Error::new(io::ErrorKind::WouldBlock, "TUIC UDP session limit reached")
        })?;
        let socket = (self.open_udp)(route.connection.remote_address())?;
        let entry = self
            .sessions
            .entry(route.assoc_id)
            .or_insert_with(|| Arc::new(UdpSession::start(route, socket, permit)));
        Ok(entry.value().clone())
    }
}

pub(super) async fn run_unidirectional_loop(
    connection: quinn::Connection,
    udp_session_map: UdpSessionMap,
    cancel_token: CancellationToken,
    pending_commands: Vec<pre_auth::UniReader>,
) -> std::io::Result<()> {
    let mut tasks = JoinSet::new();
    tasks.spawn(udp_session_map.clone().cleanup(cancel_token.clone()));
    let mut pending = pending_commands.into_iter();
    loop {
        tokio::task::coop::consume_budget().await;
        let Some(reader) = next_reader(&connection, &mut tasks, &mut pending).await? else {
            return Ok(());
        };
        spawn_command(
            &mut tasks,
            &connection,
            reader,
            &udp_session_map,
            &cancel_token,
        );
    }
}
fn spawn_command(
    tasks: &mut JoinSet<()>,
    connection: &quinn::Connection,
    reader: pre_auth::UniReader,
    udp_session_map: &UdpSessionMap,
    cancel_token: &CancellationToken,
) {
    // The cleanup task does not count towards stream admission.
    if !stream_capacity(&udp_session_map.resources, tasks.len().saturating_sub(1)) {
        return;
    }
    let Some(permit) = udp_session_map.resources.try_stream() else {
        return;
    };
    let command = handle_uni(
        connection.clone(),
        reader,
        udp_session_map.clone(),
        cancel_token.clone(),
    );
    tasks.spawn(inherit_accounting(async move {
        let _permit = permit;
        command.await;
    }));
}

async fn next_reader(
    connection: &quinn::Connection,
    tasks: &mut JoinSet<()>,
    pending: &mut impl Iterator<Item = pre_auth::UniReader>,
) -> io::Result<Option<pre_auth::UniReader>> {
    if let Some(reader) = pending.next() {
        return Ok(Some(reader));
    }
    let Some(recv) = accept_stream(tasks, connection.accept_uni(), "unidirectional").await? else {
        return Ok(None);
    };
    Ok(Some(pre_auth::read_uni_stream(recv).boxed()))
}

async fn handle_uni(
    connection: quinn::Connection,
    reader: pre_auth::UniReader,
    map: UdpSessionMap,
    cancel: CancellationToken,
) {
    let command = process_uni_stream(&connection, reader, map, cancel);
    let result = timeout(Duration::from_secs(30), command)
        .await
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "TUIC command timed out",
            ))
        });
    if let Err(e) = result {
        error!("Error processing uni stream, closing connection: {e}");
        connection.close(0u32.into(), b"");
    }
}

/// Process a single uni stream command. Per TUIC protocol, each uni stream
/// carries exactly one command (PACKET or DISSOCIATE on server side).
async fn process_uni_stream(
    connection: &quinn::Connection,
    reader: pre_auth::UniReader,
    udp_session_map: UdpSessionMap,
    cancel_token: CancellationToken,
) -> std::io::Result<()> {
    let data = match reader.await? {
        None => return Ok(()),
        Some(pre_auth::UniCommand::Data(data)) => data,
        Some(_) => return Err(packet::invalid("duplicate TUIC authentication")),
    };
    match data[1] {
        COMMAND_TYPE_DISSOCIATE => {
            udp_session_map.dissociate(u16::from_be_bytes([data[2], data[3]]));
            Ok(())
        }
        COMMAND_TYPE_PACKET => {
            let packet = parse_udp_packet(&data)?;
            process_udp_packet(connection, &udp_session_map, packet, true, &cancel_token)
        }
        kind => Err(io::Error::other(format!(
            "invalid uni stream command type: {kind}"
        ))),
    }
}

fn process_udp_packet(
    connection: &quinn::Connection,
    udp_session_map: &UdpSessionMap,
    packet: UdpPacket<'_>,
    is_uni_stream: bool,
    cancel_token: &CancellationToken,
) -> std::io::Result<()> {
    let assoc_id = packet.assoc_id;
    let Some((remote_location, payload)) = udp_session_map.reassemble(packet)? else {
        return Ok(());
    };
    let Some(session) =
        udp_session_map.session(connection, assoc_id, is_uni_stream, cancel_token)?
    else {
        return Ok(());
    };
    if let Err(e) = session.send_socket.send_to(payload, remote_location) {
        error!("Failed to forward UDP payload for session {assoc_id}: {e}");
        udp_session_map
            .sessions
            .remove_if(&assoc_id, |_, current| Arc::ptr_eq(current, &session));
    }
    Ok(())
}

pub(super) async fn run_datagram_loop(
    connection: quinn::Connection,
    udp_session_map: UdpSessionMap,
    cancel_token: CancellationToken,
) -> std::io::Result<()> {
    loop {
        tokio::task::coop::consume_budget().await;
        let data = connection
            .read_datagram()
            .await
            .map_err(|err| std::io::Error::other(format!("failed to read datagram: {err}")))?;
        let Some(packet) = datagram(&data)? else {
            continue;
        };
        if let Err(e) =
            process_udp_packet(&connection, &udp_session_map, packet, false, &cancel_token)
        {
            error!("Failed to process datagram UDP packet: {e}");
        }
    }
}

fn datagram(data: &[u8]) -> io::Result<Option<UdpPacket<'_>>> {
    let [version, command, ..] = data else {
        return Err(io::Error::other("invalid message: too short"));
    };
    if *version != 5 {
        return Err(io::Error::other(format!("unknown version: {version}")));
    }
    match *command {
        COMMAND_TYPE_HEARTBEAT => Ok(None),
        COMMAND_TYPE_PACKET => parse_udp_packet(data).map(Some),
        _ => Err(io::Error::other(format!("unknown command: {command}"))),
    }
}
#[cfg(test)]
mod lifecycle_tests;
