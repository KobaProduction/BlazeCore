use super::*;
use crate::xhttp::stream::{Allocation, PacketMemory};
type Result<T, E = StatusCode> = std::result::Result<T, E>;
impl PacketRequest {
    pub(super) fn new(
        session: Arc<Session>,
        sequence: u64,
    ) -> Result<(Self, BudgetPermit), Rejection> {
        let (primary, permit) = session.begin_packet(sequence)?;
        Ok((
            Self {
                session,
                sequence,
                reserved: false,
                primary,
            },
            permit,
        ))
    }

    fn touch(&self) {
        if self.primary {
            let state = self.session.state.lock();
            // Only the original receiver of the missing head packet can sustain other POSTs.
            if self.sequence == state.next && !state.pending.contains_key(&self.sequence) {
                self.session.activity.touch();
            }
        }
    }

    fn decrement(counts: &mut BTreeMap<u64, usize>, sequence: u64) {
        let count = counts.get_mut(&sequence).unwrap();
        *count -= 1;
        if *count == 0 {
            counts.remove(&sequence);
        }
    }
}
impl Drop for PacketRequest {
    fn drop(&mut self) {
        let mut state = self.session.state.lock();
        Self::decrement(&mut state.receiving, self.sequence);
        if self.reserved {
            Self::decrement(&mut state.reserved, self.sequence);
        }
        self.session.progress.notify_waiters();
    }
}
impl Session {
    fn begin_packet(&self, sequence: u64) -> Result<(bool, BudgetPermit), Rejection> {
        let session = self;
        let mut state = session.state.lock();
        if session.cancel.is_cancelled() {
            return Err(StatusCode::SERVICE_UNAVAILABLE.into());
        }
        if state.upload == Upload::Stream || state.upload_deadline.is_some() {
            return Err(StatusCode::CONFLICT.into());
        }
        let permit = self
            .packet_permit(&state, sequence)
            .ok_or(Rejection::Full)?;
        let count = state.receiving.entry(sequence).or_default();
        *count += 1;
        Ok((*count == 1, permit))
    }
    fn packet_permit(&self, state: &SessionState, sequence: u64) -> Option<BudgetPermit> {
        let session = self;
        session.packet_requests.acquire(1).or_else(|| {
            // Far requests and duplicates cannot consume the missing head's last slot.
            if sequence == state.next && !state.receiving.contains_key(&sequence) {
                session.head_request.acquire(1)
            } else {
                None
            }
        })
    }
    fn validate_packet(&self, state: &SessionState) -> Result<()> {
        if self.cancel.is_cancelled() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if state.upload == Upload::Stream {
            return Err(StatusCode::CONFLICT);
        }
        Ok(())
    }
}
struct PacketPlan {
    initial: Vec<u8>,
    includes_body: bool,
    max: usize,
    reservation: usize,
    headroom: usize,
    capacity: usize,
    timeout: Duration,
}
impl PacketPlan {
    fn new(config: &ResolvedXhttpServerConfig, request: &Request<()>) -> Result<Self> {
        let max = Self::maximum(config);
        let initial = wire::uplink::read(&config.uplink, request.headers())
            .map_err(|_| StatusCode::BAD_REQUEST)?;
        let includes_body = config.uplink.uplink_data_placement.includes_body();
        let size = initial.len();
        let session_limit = config.limits.session_byte_limit().unwrap_or(usize::MAX);
        let headroom = max.min(session_limit);
        let reservation = Self::reservation(request, includes_body, size, max, headroom)?;
        Self::validate(size, max, reservation, session_limit)?;
        Ok(Self {
            initial,
            includes_body,
            max,
            reservation,
            headroom,
            capacity: config.buffered_posts(),
            timeout: Duration::from_secs(config.limits.packet_timeout_secs),
        })
    }
    fn maximum(config: &ResolvedXhttpServerConfig) -> usize {
        config
            .sc_max_each_post_bytes
            .bounds((1_000_000, 1_000_000), false)
            .unwrap()
            .1 as usize
    }
    fn validate(size: usize, max: usize, reservation: usize, session_limit: usize) -> Result<()> {
        if size > max {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        if reservation > session_limit {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        Ok(())
    }
    fn reservation(
        request: &Request<()>,
        includes_body: bool,
        size: usize,
        max: usize,
        headroom: usize,
    ) -> Result<usize> {
        let Some(length) = request
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .filter(|_| includes_body)
        else {
            return Ok(if includes_body { headroom } else { size });
        };
        let length = length
            .to_str()
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .ok_or(StatusCode::BAD_REQUEST)?;
        if length > max.saturating_sub(size) as u64 {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Ok(size + length as usize)
    }
}
enum Admission {
    Wait,
    Duplicate,
    Reserved(PacketMemory),
}
impl PacketRequest {
    fn reserve(&mut self, plan: &PacketPlan) -> Result<Admission> {
        let mut state = self.session.state.lock();
        self.session.validate_packet(&state)?;
        state.upload = Upload::Packet;
        let sequence = self.sequence;
        if sequence < state.next {
            return Ok(Admission::Duplicate);
        }
        if sequence.saturating_sub(state.next) >= plan.capacity as u64 {
            return state
                .downloaded
                .then_some(Admission::Wait)
                .ok_or(StatusCode::SERVICE_UNAVAILABLE);
        }
        let Some(memory) = plan.reserve(&self.session, &state, sequence) else {
            return Ok(Admission::Wait);
        };
        *state.reserved.entry(sequence).or_default() += 1;
        self.reserved = true;
        self.session.progress.notify_waiters();
        Ok(Admission::Reserved(memory))
    }
    async fn wait(&mut self, plan: &PacketPlan) -> Result<Option<PacketMemory>> {
        let session = self.session.clone();
        loop {
            let released = session.memory.packet_space_released();
            let progress = session.progress.notified();
            tokio::pin!(released, progress);
            released.as_mut().enable();
            progress.as_mut().enable();
            match self.reserve(plan)? {
                Admission::Wait => {}
                Admission::Duplicate => return Ok(None),
                Admission::Reserved(memory) => return Ok(Some(memory)),
            }
            tokio::select! {
                _ = released => {},
                _ = progress => {},
            }
        }
    }
    async fn admit(
        &mut self,
        plan: &PacketPlan,
        request: &Request<()>,
    ) -> Result<Option<PacketMemory>> {
        let arrived = tokio::time::Instant::now();
        let session = self.session.clone();
        let admission = self.wait(plan);
        let timeout = plan.timeout;
        let cancelled = async {
            match request.extensions().get::<RequestReset>() {
                Some(reset) => reset.0.cancelled().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            // A reset before body admission withdraws only this request, not the session.
            _ = cancelled => Err(StatusCode::CONFLICT),
            _result = session.activity.idle(arrived, timeout, admission) => {
                _result.map_err(|_| StatusCode::REQUEST_TIMEOUT)?
            }
        }
    }
}
impl PacketPlan {
    fn reserve(
        &self,
        session: &Session,
        state: &SessionState,
        sequence: u64,
    ) -> Option<PacketMemory> {
        let contiguous = state.predecessors_available(sequence, &state.reserved);
        // Out-of-order packets must leave space for their missing predecessor.
        let headroom = if contiguous || sequence == state.next {
            0
        } else {
            self.headroom
        };
        session.memory.reserve_packet(self.reservation, headroom)
    }
}
impl PacketPlan {
    fn next_size(&self, current: usize, additional: usize) -> Result<usize> {
        current
            .checked_add(additional)
            .filter(|size| *size <= self.max)
            .ok_or(StatusCode::PAYLOAD_TOO_LARGE)
    }
}
struct Intake {
    // Drop the markers before any byte permits on cancellation.
    request: PacketRequest,
    chunks: Vec<Allocation>,
    memory: PacketMemory,
}
impl Intake {
    fn touch(&self, activity: &Activity) {
        activity.touch();
        self.request.touch();
    }
    async fn copy_initial(&mut self, initial: &[u8], activity: &Activity) -> Result<()> {
        self.chunks.push(
            self.memory
                .copy(initial)
                .await
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?,
        );
        self.touch(activity);
        Ok(())
    }
    async fn read(
        &mut self,
        plan: &PacketPlan,
        body: &mut Reader,
        activity: &Activity,
    ) -> Result<()> {
        let mut size = plan.initial.len();
        if size > 0 {
            self.copy_initial(&plan.initial, activity).await?;
        }
        if !plan.includes_body {
            return Ok(());
        }
        while let Some(data) = next_data(body).await? {
            size = plan.next_size(size, data.len())?;
            if data.len() != 0 {
                self.memory
                    .retain(data, &mut self.chunks)
                    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                self.touch(activity);
            }
        }
        Ok(())
    }
    async fn receive(&mut self, plan: &PacketPlan, body: &mut Reader) -> Result<()> {
        let activity = Activity::new();
        let intake = self.read(plan, body, &activity);
        activity
            .idle(tokio::time::Instant::now(), plan.timeout, intake)
            .await
            .map_err(|_| StatusCode::REQUEST_TIMEOUT)?
    }
}
async fn next_data(body: &mut Reader) -> Result<Option<Allocation>> {
    loop {
        match body.receiver.recv().await {
            Some(Event::Allocated(data)) => return Ok(Some(data)),
            Some(Event::Flush(ack) | Event::Drain(ack)) => {
                let _ = ack.send(());
                continue;
            }
            Some(Event::Finish) => return Ok(None),
            Some(Event::Data(_) | Event::Error(_)) | None => {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
    }
}
enum Commit {
    Duplicate,
    Accepted(Option<Writer>),
}
impl Session {
    fn commit_packet(
        &self,
        sequence: u64,
        chunks: Vec<Allocation>,
        capacity: usize,
    ) -> Result<Commit> {
        let mut state = self.state.lock();
        if self.cancel.is_cancelled() {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if sequence < state.next {
            return Ok(Commit::Duplicate);
        }
        if let Some(previous) = state.pending.get(&sequence) {
            return duplicate(previous, &chunks).map(|()| Commit::Duplicate);
        }
        if state.pending.len() >= capacity {
            self.cancel.cancel();
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        state.pending.insert(
            sequence,
            chunks.into_iter().map(|chunk| chunk.into_bytes()).collect(),
        );
        Ok(Commit::Accepted(state.writer.take()))
    }
    fn next_packet(&self) -> io::Result<Option<Vec<Bytes>>> {
        let mut state = self.state.lock();
        let next = state.next;
        let packet = state.pending.remove(&next);
        if packet.is_some() {
            state.next = next
                .checked_add(1)
                .ok_or_else(|| io::Error::other("sequence exhausted"))?;
            self.progress.notify_waiters();
        }
        Ok(packet)
    }
    async fn forward(&self, mut writer: Writer) -> io::Result<()> {
        loop {
            let packet = self.next_packet()?;
            match packet {
                Some(packet) => {
                    for chunk in packet {
                        writer.forward(chunk).await?;
                    }
                }
                None => self.ready.notified().await,
            }
        }
    }
}
fn duplicate(previous: &[Bytes], chunks: &[Allocation]) -> Result<()> {
    if previous
        .iter()
        .flat_map(|b| b.iter())
        .eq(chunks.iter().flat_map(|b| b.as_ref().iter()))
    {
        return Ok(());
    }
    Err(StatusCode::CONFLICT)
}
impl State {
    pub(super) async fn packet(
        self: &Arc<Self>,
        request: &Request<()>,
        mut body: Reader,
        id: String,
        sequence: u64,
    ) -> Result<(Body, bool), Rejection> {
        let session = self.session(&id)?;
        let admission = PacketRequest::new(session.clone(), sequence)
            .map_err(|error| self.reject_packet(request, (&id, sequence), &session, error))?;
        let result = self.packet_body(request, &mut body, admission).await;
        if matches!(result, Err(status) if status != StatusCode::CONFLICT) {
            self.close_session(&id, &session);
        }
        result.map_err(Into::into)
    }
    fn reject_packet(
        &self,
        request: &Request<()>,
        (id, sequence): (&str, u64),
        session: &Arc<Session>,
        error: Rejection,
    ) -> Rejection {
        if error == Rejection::Full && request.version() == http::Version::HTTP_2 {
            log::debug!(
                "XHTTP session {id} request limit reached; refusing unaccepted packet {sequence}"
            );
            return Rejection::Full;
        }
        if error != Rejection::Status(StatusCode::CONFLICT) {
            self.close_session(id, session);
        }
        match error {
            Rejection::Full => StatusCode::SERVICE_UNAVAILABLE.into(),
            error => error,
        }
    }
    pub(super) async fn packet_body(
        &self,
        request: &Request<()>,
        body: &mut Reader,
        (packet, _permit): (PacketRequest, BudgetPermit),
    ) -> Result<(Body, bool)> {
        let session = packet.session.clone();
        session.validate_packet(&session.state.lock())?;
        let plan = PacketPlan::new(&self.config, request)?;
        let ingest = self.ingest(request, body, packet, plan);
        let work = async {
            ingest.await?;
            if session.cancel.is_cancelled() {
                Err(StatusCode::SERVICE_UNAVAILABLE)
            } else {
                Ok((Body::Empty, false))
            }
        };
        tokio::select! {
            _result = work => _result,
            _ = session.cancel.cancelled() => Err(StatusCode::SERVICE_UNAVAILABLE),
        }
    }
    async fn ingest(
        &self,
        request: &Request<()>,
        body: &mut Reader,
        mut packet: PacketRequest,
        plan: PacketPlan,
    ) -> Result<()> {
        let Some(memory) = packet.admit(&plan, request).await? else {
            return Ok(());
        };
        body.start();
        let mut intake = Intake {
            request: packet,
            chunks: Vec::new(),
            memory,
        };
        intake.receive(&plan, body).await?;
        let session = &intake.request.session;
        let commit =
            session.commit_packet(intake.request.sequence, intake.chunks, plan.capacity)?;
        if let Commit::Accepted(writer) = commit {
            drop(intake.memory);
            self.accept_packet(session, writer);
        }
        Ok(())
    }
    fn accept_packet(&self, session: &Arc<Session>, writer: Option<Writer>) {
        if let Some(writer) = writer {
            self.spawn_packet_forwarder(session.clone(), writer);
        }
        session.ready.notify_one();
    }
    fn spawn_packet_forwarder(&self, session: Arc<Session>, writer: Writer) {
        self.tasks.spawn(async move {
            let work = session.forward(writer);
            tokio::select! {
                _ = session.cancel.cancelled() => {},
                _ = work => { session.cancel.cancel(); }
            }
        });
    }
}
