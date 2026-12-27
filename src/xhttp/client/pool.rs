use super::*;
impl Leg {
    fn admit(self, carrier: &Carrier) -> io::Result<Option<OwnedSemaphorePermit>> {
        if self.receive_admission {
            carrier.admit_download()
        } else {
            Ok(None)
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(super) struct Leg {
    pub separate_download: bool,
    pub receive_admission: bool,
}

enum Selection {
    Ready(Box<Lease>),
    New(Arc<Slot>, Arc<SlotPermit>),
}
type H1Permit = (OwnedSemaphorePermit, Option<Arc<xmux::Reuse>>);
struct Lanes {
    split: bool,
    count: u32,
    receive: Option<H1Permit>,
    send: Option<H1Permit>,
    cached: Option<Lease>,
}
impl Client {
    #[cfg(test)]
    pub(super) async fn lease(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        receive_admission: bool,
    ) -> io::Result<Lease> {
        self.lease_leg(
            dialer,
            Leg {
                receive_admission,
                ..Leg::default()
            },
            LogicalClient::Initial(None),
        )
        .await
    }
    fn xmux(&self, separate_download: bool) -> &xmux::Pool<RouteKey> {
        if separate_download {
            &self.download.as_ref().unwrap().xmux
        } else {
            &self.xmux
        }
    }

    pub(super) async fn lease_leg(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        leg: Leg,
        logical: LogicalClient<'_>,
    ) -> io::Result<Lease> {
        let (slot, permit) = match self.select(dialer, leg, logical)? {
            Selection::Ready(lease) => return Ok(*lease),
            Selection::New(slot, permit) => (slot, permit),
        };
        let initialized = self.initialize(&slot, permit, leg).await;
        if initialized.is_err() {
            self.slots.lock().retain(|entry| !Arc::ptr_eq(entry, &slot));
        }
        initialized
    }

    pub(super) fn request_limit(&self) -> usize {
        self.config
            .limits
            .request_limit_with(self.resources.limits())
    }
    fn select(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        leg: Leg,
        logical: LogicalClient<'_>,
    ) -> io::Result<Selection> {
        let mut slots = self.slots.lock();
        let idle = Duration::from_secs(self.config.pool.idle_timeout_secs);
        slots.retain(|slot| slot.retain(idle));
        let cap = self.config.pool.max_connections;
        let logical = self.logical(&slots, dialer, leg, logical);
        let limit = self.request_limit();
        if let Some(lease) = slots
            .iter()
            .filter(|slot| Arc::ptr_eq(&slot.logical, &logical))
            .find_map(|slot| slot.try_lease(limit, leg.receive_admission))
        {
            return Ok(Selection::Ready(Box::new(lease)));
        }
        Self::make_room(&mut slots, cap)?;
        let slot = self.new_slot(logical, dialer);
        let permit = slot.permit().ok_or_else(crate::resources::exhausted)?;
        slots.push(slot.clone());
        Ok(Selection::New(slot, permit))
    }
    fn new_slot(&self, logical: Arc<xmux::Reuse>, dialer: &Arc<dyn CarrierDialer>) -> Arc<Slot> {
        let limit = self.config.limits.max_requests_per_connection;
        Arc::new(Slot {
            logical,
            _dialer: dialer.clone(),
            carrier: OnceCell::new(),
            requests: Arc::new(Semaphore::new(limit)),
            limit,
            last_used: parking_lot::Mutex::new(tokio::time::Instant::now()),
        })
    }
    fn logical(
        &self,
        slots: &[Arc<Slot>],
        dialer: &Arc<dyn CarrierDialer>,
        leg: Leg,
        logical: LogicalClient<'_>,
    ) -> Arc<xmux::Reuse> {
        let cap = self.config.pool.max_connections;
        match logical {
            LogicalClient::Initial(marker) => {
                let may_grow = cap.is_none_or(|cap| {
                    slots.len() < cap || slots.iter().any(|slot| slot.active() == 0)
                });
                self.xmux(leg.separate_download)
                    .select(dialer.route_key(), marker, may_grow)
            }
            LogicalClient::Selected(client) => client.clone(),
        }
    }
    async fn initialize(
        &self,
        slot: &Slot,
        permit: Arc<SlotPermit>,
        leg: Leg,
    ) -> io::Result<Lease> {
        let carrier = self.dial(&slot._dialer, leg.separate_download).await?;
        let limit = self.request_limit();
        if carrier.capacity(limit) == 0 {
            return Err(crate::resources::exhausted());
        }
        let reservation = carrier
            .try_reserve()?
            .ok_or_else(crate::resources::exhausted)?;
        let download_permit = leg.admit(&carrier)?;
        // Publish only after the initializer owns its stream credit.
        assert!(slot.carrier.set(carrier.clone()).is_ok());
        Ok(Lease {
            logical: slot.logical.clone(),
            carrier,
            reservation: Some(reservation),
            download_permit,
            slot_permit: permit,
        })
    }
    fn make_room(slots: &mut Vec<Arc<Slot>>, cap: Option<usize>) -> io::Result<()> {
        if cap.is_none_or(|cap| slots.len() < cap) {
            return Ok(());
        }
        let oldest = slots
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.active() == 0)
            .min_by_key(|(_, slot)| *slot.last_used.lock())
            .map(|(index, _)| index)
            .ok_or_else(crate::resources::exhausted)?;
        slots.remove(oldest);
        Ok(())
    }

    pub(super) fn route_gate(&self, key: &RouteKey) -> Arc<tokio::sync::Mutex<()>> {
        let mut gates = self.allocation.lock();
        gates.retain(|_, gate| gate.strong_count() != 0);
        let entry = gates.entry(key.clone()).or_default();
        let gate = entry
            .upgrade()
            .unwrap_or_else(|| Arc::new(tokio::sync::Mutex::new(())));
        *entry = Arc::downgrade(&gate);
        gate
    }

    fn reserve_lanes(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        marker: &Arc<()>,
    ) -> io::Result<Lanes> {
        let split = self.mode != XhttpMode::StreamOne;
        let receive_h1 = self.download_version() == XhttpVersion::H1;
        let send_h1 = split && self.version == XhttpVersion::H1;
        let count = u32::from(receive_h1) + u32::from(send_h1);
        let upload_logical = (send_h1 && self.mode == XhttpMode::PacketUp)
            .then(|| self.xmux.select(dialer.route_key(), Some(marker), true));
        let key = dialer.route_key();
        let reuse = upload_logical.as_ref().map(|client| (key, client));
        let (mut permits, cached_upload) = self.h1.reserve(count, reuse)?;
        let first_permit = receive_h1.then(|| permits.split(1).unwrap());
        let second_permit = (send_h1 && cached_upload.is_none()).then(|| permits.split(1).unwrap());
        let receive = first_permit.map(|permit| (permit, None));
        let send = second_permit.map(|permit| (permit, upload_logical));
        Ok(Lanes {
            split,
            count,
            receive,
            send,
            cached: cached_upload,
        })
    }
    fn download_leg(&self) -> Leg {
        Leg {
            separate_download: self.download.is_some(),
            receive_admission: self.config.pool.h2_receive_admission,
        }
    }
    pub(super) async fn allocate_lanes(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        marker: &Arc<()>,
    ) -> io::Result<(Lease, Option<Lease>)> {
        let lanes = self.reserve_lanes(dialer, marker)?;
        let _allocation = if lanes.count < 1 + u32::from(lanes.split) {
            Some(self.route_gate(dialer.route_key()).lock_owned().await)
        } else {
            None
        };
        let leg = self.download_leg();
        let receive = self.initial_lease(dialer, leg, lanes.receive, marker);
        let send = self.initial_upload(dialer, marker, lanes.split, (lanes.cached, lanes.send));
        let (download, mut upload) = if lanes.count == 2 {
            tokio::try_join!(receive, send)?
        } else {
            (receive.await?, send.await?)
        };
        if self.mode == XhttpMode::PacketUp {
            // Unsent QUIC stream IDs become visible when later requests open higher IDs.
            // Release the admission probe until an uplink request actually has data to send.
            upload.as_mut().unwrap().reservation.take();
        }
        Ok((download, upload))
    }
    async fn initial_upload(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        marker: &Arc<()>,
        split: bool,
        (cached, send): (Option<Lease>, Option<H1Permit>),
    ) -> io::Result<Option<Lease>> {
        if cached.is_some() || !split {
            return Ok(cached);
        }
        self.initial_lease(dialer, Leg::default(), send, marker)
            .await
            .map(Some)
    }
    async fn initial_lease(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        leg: Leg,
        h1: Option<H1Permit>,
        marker: &Arc<()>,
    ) -> io::Result<Lease> {
        let separate_download = leg.separate_download;
        if let Some((permit, logical)) = h1 {
            let logical = logical.unwrap_or_else(|| {
                self.xmux(separate_download)
                    .select(dialer.route_key(), Some(marker), true)
            });
            return self
                .h1_lease(dialer, separate_download, permit, logical)
                .await;
        }
        self.lease_leg(dialer, leg, LogicalClient::Initial(Some(marker)))
            .await
    }
    pub(super) async fn h1_lease(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        separate_download: bool,
        permit: OwnedSemaphorePermit,
        logical: Arc<xmux::Reuse>,
    ) -> io::Result<Lease> {
        Ok(Lease {
            logical,
            carrier: self.dial(dialer, separate_download).await?,
            reservation: None,
            download_permit: None,
            slot_permit: Arc::new(SlotPermit {
                _permit: permit,
                slot: None,
            }),
        })
    }
}
