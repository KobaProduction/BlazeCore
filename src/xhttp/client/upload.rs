use super::*;
use crate::{resources::BudgetPermit, xhttp::stream::Allocation};
pub(super) struct UploadLeg {
    pub lane: Lease,
    pub dialer: Arc<dyn CarrierDialer>,
    pub reader: Reader,
    pub session: Session,
    pub memory: Memory,
}
struct Pipeline<'a> {
    client: &'a Client,
    reader: Reader,
    logical: Arc<xmux::Reuse>,
    dialer: Arc<dyn CarrierDialer>,
    session: Session,
    sequence: u64,
    concurrency: usize,
    depth: u64,
    maximum: usize,
    unacknowledged: Arc<Budget>,
}
struct Post {
    request: Request<Body>,
    dialer: Arc<dyn CarrierDialer>,
    logical: Arc<xmux::Reuse>,
    lane: Lease,
    _request_permit: BudgetPermit,
    _byte_permit: BudgetPermit,
    sequence: u64,
}
struct Pending {
    post: Post,
    interval: Duration,
    uploaded: tokio::sync::oneshot::Receiver<()>,
}
type Ack = io::Result<(Lease, u64)>;
impl Client {
    pub(super) async fn upload(&self, leg: UploadLeg) -> io::Result<()> {
        let tasks = Tasks::new();
        if self.mode == XhttpMode::PacketUp {
            return self.packets(leg, &tasks).await;
        }
        let request = self.request(&leg.session.id, None, true, Body::stream(leg.reader))?;
        let mut upload = leg.lane;
        upload.logical.used_request();
        let context = RequestContext::stream(&tasks);
        let response = upload.request(self, request, leg.memory, context).await?;
        drain_response(response).await?;
        tokio::select! {
            biased;
            _error = upload.carrier.failed() => Err(_error),
            _ = tasks.cancel.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
            _ = tasks.wait() => Ok(()),
        }
    }
    fn maximum(&self) -> io::Result<usize> {
        let mut max_packet_bytes = wire::sample(
            self.config
                .sc_max_each_post_bytes
                .bounds((1_000_000, 1_000_000), false)?,
        ) as usize;
        if !self.config.uplink.uplink_data_placement.includes_body() {
            // Leave room in the default 8 KiB header budget for metadata and base64 expansion.
            max_packet_bytes = max_packet_bytes.min(4096);
        }
        Ok(max_packet_bytes)
    }
    fn concurrency(&self) -> usize {
        if self.version == XhttpVersion::H1 {
            1
        } else {
            // The download leg retains one request slot for the logical session.
            self.config
                .limits
                .session_request_limit()
                .map_or(usize::MAX, |limit| limit - 1)
        }
    }
    pub(super) async fn packets(&self, leg: UploadLeg, tasks: &Tasks) -> io::Result<()> {
        let memory = leg.memory;
        let lookahead =
            self.version == XhttpVersion::H1 && self.config.limits.session_byte_limit().is_none();
        let logical = leg.lane.logical.clone();
        let mut pipeline = Pipeline::new(self, leg.reader, leg.dialer, leg.session, logical)?;
        let mut queue = PacketQueue::new(leg.lane, lookahead);
        while let Some(Pending {
            post,
            interval,
            uploaded,
        }) = pipeline.next(&mut queue).await?
        {
            let ack = self.send_packet(post, memory.clone(), tasks);
            queue.send(ack, interval, uploaded).await?;
            pipeline.advance()?;
        }
        Ok(())
    }
    async fn send_packet(&self, post: Post, memory: Memory, tasks: &Tasks) -> Ack {
        let mut lane = self
            .packet_send_lane(post.lane, &post.dialer, &post.logical)
            .await?;
        let context = RequestContext {
            tasks,
            packet: true,
        };
        let response = lane.request(self, post.request, memory, context).await?;
        if response.into_body().read(&mut [0; 1]).await? != 0 {
            return Err(io::Error::other("nonempty XHTTP packet acknowledgement"));
        }
        Ok((lane, post.sequence))
    }
    fn interval(&self) -> io::Result<Duration> {
        Ok(Duration::from_millis(wire::sample(
            self.config
                .sc_min_posts_interval_ms
                .bounds((30, 30), false)?,
        ) as u64))
    }
    fn return_h1_upload(
        &self,
        queue: &mut PacketQueue<impl Future<Output = io::Result<(Lease, u64)>>>,
        dialer: &Arc<dyn CarrierDialer>,
    ) {
        if self.version == XhttpVersion::H1
            && let Some(lane) = queue.take_idle()
        {
            self.h1.put(dialer.clone(), lane);
        }
    }
    pub(super) async fn packet_send_lane(
        &self,
        mut lane: Lease,
        dialer: &Arc<dyn CarrierDialer>,
        logical: &Arc<xmux::Reuse>,
    ) -> io::Result<Lease> {
        let rotate = !Arc::ptr_eq(&lane.logical, logical);
        if self.version == XhttpVersion::H1 {
            return self.h1_send_lane(lane, dialer, logical, rotate).await;
        }
        if rotate {
            drop(lane);
            lane = self.packet_lane(dialer, logical).await?;
        }
        if lane.reservation.is_some() && !lane.carrier.closed() {
            return Ok(lane);
        }
        if let Ok(Some(reservation)) = lane.carrier.try_reserve() {
            lane.reservation = Some(reservation);
            return Ok(lane);
        }
        self.reacquire(lane, dialer, logical).await
    }
    async fn h1_send_lane(
        &self,
        mut lane: Lease,
        dialer: &Arc<dyn CarrierDialer>,
        logical: &Arc<xmux::Reuse>,
        rotate: bool,
    ) -> io::Result<Lease> {
        if rotate {
            lane.logical = logical.clone();
            if let Some(cached) = self.h1.take(dialer.route_key(), logical) {
                return Ok(cached);
            }
        }
        if rotate || lane.carrier.closed() {
            drop(lane.carrier);
            lane.carrier = self.dial(dialer, false).await?;
        }
        Ok(lane)
    }
    async fn reacquire(
        &self,
        lane: Lease,
        dialer: &Arc<dyn CarrierDialer>,
        logical: &Arc<xmux::Reuse>,
    ) -> io::Result<Lease> {
        let gate = self.route_gate(dialer.route_key());
        let _allocation = gate.lock().await;
        if lane.carrier.closed() {
            drop(lane);
            return self
                .lease_leg(dialer, Leg::default(), LogicalClient::Selected(logical))
                .await;
        }
        // Another session may own this carrier's credit. The request is still unsent.
        Ok(self
            .lease_leg(dialer, Leg::default(), LogicalClient::Selected(logical))
            .await
            .unwrap_or(lane))
    }

    async fn packet_lane(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        logical: &Arc<xmux::Reuse>,
    ) -> io::Result<Lease> {
        if self.version == XhttpVersion::H1 {
            let (permit, cached) = self.h1.reserve(1, Some((dialer.route_key(), logical)))?;
            if let Some(cached) = cached {
                return Ok(cached);
            }
            return self.h1_lease(dialer, false, permit, logical.clone()).await;
        }
        let gate = self.route_gate(dialer.route_key());
        let _allocation = gate.lock().await;
        self.lease_leg(dialer, Leg::default(), LogicalClient::Selected(logical))
            .await
    }
}

async fn drain_response(response: http::Response<Reader>) -> io::Result<()> {
    if response.status() != StatusCode::OK {
        return Err(io::Error::other(format!(
            "XHTTP upload status {}",
            response.status()
        )));
    }
    let mut body = response.into_body();
    let mut buffer = [0; 4096];
    while body.read(&mut buffer).await? != 0 {}
    Ok(())
}
impl<'a> Pipeline<'a> {
    fn new(
        client: &'a Client,
        reader: Reader,
        dialer: Arc<dyn CarrierDialer>,
        session: Session,
        logical: Arc<xmux::Reuse>,
    ) -> io::Result<Self> {
        Ok(Self {
            client,
            reader,
            dialer,
            session,
            logical,
            sequence: 0,
            depth: client.config.packet_pipeline_depth as u64,
            concurrency: client.concurrency(),
            maximum: client.maximum()?,
            unacknowledged: Arc::new(Budget::new(client.config.limits.session_byte_limit())),
        })
    }
    fn advance(&mut self) -> io::Result<()> {
        self.sequence = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| io::Error::other("XHTTP sequence exhausted"))?;
        Ok(())
    }
    async fn event(
        &mut self,
        queue: &mut PacketQueue<impl Future<Output = Ack>>,
    ) -> io::Result<Event> {
        queue
            .event(
                &mut self.reader,
                self.sequence,
                self.concurrency,
                self.depth,
            )
            .await
    }
    async fn next(
        &mut self,
        queue: &mut PacketQueue<impl Future<Output = Ack>>,
    ) -> io::Result<Option<Pending>> {
        loop {
            match self.event(queue).await? {
                Event::Allocated(data) => return self.stage(queue, data).await.map(Some),
                Event::Flush(ack) => {
                    let _ = ack.send(());
                }
                Event::Drain(ack) => {
                    self.drain(queue).await?;
                    let _ = ack.send(());
                }
                Event::Finish => {
                    self.drain(queue).await?;
                    return Ok(None);
                }
                Event::Error(error) => return Err(error),
                Event::Data(_) => unreachable!("the public upload writer emits owned allocations"),
            }
        }
    }
    async fn drain(
        &mut self,
        queue: &mut PacketQueue<impl Future<Output = Ack>>,
    ) -> io::Result<()> {
        queue.drain().await?;
        self.client.return_h1_upload(queue, &self.dialer);
        Ok(())
    }
    async fn stage(
        &mut self,
        queue: &mut PacketQueue<impl Future<Output = Ack>>,
        data: Allocation,
    ) -> io::Result<Pending> {
        let (chunks, size) = queue.stage(&mut self.reader, data, self.maximum).await?;
        if self.client.version == XhttpVersion::H1 {
            queue.drain().await?;
        }
        queue.pace().await?;
        let request_permit = queue.request_credit(&self.client.budgets.requests).await?;
        let byte_permit = queue.byte_credit(&self.unacknowledged, size).await?;
        let lane = self.lane(queue).await?;
        let request = self
            .client
            .packet_request(&self.session.id, self.sequence, chunks, size)?;
        self.pending(lane, request, request_permit, byte_permit)
    }
    async fn lane(
        &mut self,
        queue: &mut PacketQueue<impl Future<Output = Ack>>,
    ) -> io::Result<Lease> {
        self.logical = self
            .client
            .xmux
            .packet_client(self.dialer.route_key(), &self.logical);
        queue
            .take_lane(self.client.packet_lane(&self.dialer, &self.logical))
            .await
    }
    fn pending(
        &self,
        lane: Lease,
        mut request: Request<Body>,
        _request_permit: BudgetPermit,
        _byte_permit: BudgetPermit,
    ) -> io::Result<Pending> {
        let (written, uploaded) = UploadSignal::channel();
        request.extensions_mut().insert(written);
        let interval = self.client.interval()?;
        let post = Post {
            lane,
            request,
            dialer: self.dialer.clone(),
            logical: self.logical.clone(),
            _request_permit,
            _byte_permit,
            sequence: self.sequence,
        };
        Ok(Pending {
            post,
            interval,
            uploaded,
        })
    }
}
