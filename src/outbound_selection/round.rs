use super::*;

impl AutoProfile {
    pub(super) async fn select_inner<F, V>(
        &self,
        target: &ResolvedLocation,
        resolution: Resolution<'_>,
        round: Round<'_>,
        verify: V,
    ) -> io::Result<Choice>
    where
        F: Future<Output = io::Result<()>>,
        V: Fn(Strategy, ResolvedLocation) -> F,
    {
        let mut cached = self.selection.lock().await;
        let selection = cached.for_network(round.checkpoint);
        start_resolution(selection)?;
        let addresses = self
            .eligible_addresses(resolution.resolver, target, resolution.family)
            .await
            .inspect_err(|_| selection.defer_retry(Instant::now().into_std()))?;
        if let Some(cached) = self.cached_choice(selection, &addresses) {
            return cached;
        }
        self.run_candidates(selection, addresses[0], round, verify)
            .await
    }

    fn cached_choice(
        &self,
        selection: &mut Selection<SocketAddr>,
        addresses: &[SocketAddr],
    ) -> Option<io::Result<Choice>> {
        let now = Instant::now().into_std();
        if let Some(winner) = selection.winner(addresses, now) {
            selection.clear_retry();
            return Some(Ok(Choice::Verified(winner)));
        }
        if let Some(Retry::Exhausted(address)) = selection.retry(now)
            && addresses.contains(&address)
        {
            return Some(self.fallback(address));
        }
        selection.clear_retry();
        None
    }

    async fn eligible_addresses(
        &self,
        resolver: &Arc<dyn Resolver>,
        target: &ResolvedLocation,
        family: Option<DirectIpFamily>,
    ) -> io::Result<Vec<SocketAddr>> {
        if self.transport() == ProbeTransport::Http3 {
            let peer = self
                .egress
                .resolve_direct_udp_peer(
                    resolver,
                    target.location(),
                    target.resolved_addr(),
                    family,
                )
                .await?;
            return Ok(vec![peer]);
        }
        self.egress
            .resolve_tcp_candidates(resolver, target, family)
            .await
    }

    async fn run_candidates<F, V>(
        &self,
        selection: &mut Selection<SocketAddr>,
        address: SocketAddr,
        round: Round<'_>,
        verify: V,
    ) -> io::Result<Choice>
    where
        F: Future<Output = io::Result<()>>,
        V: Fn(Strategy, ResolvedLocation) -> F,
    {
        let _slot = self
            .resources
            .try_outbound_probe()
            .ok_or_else(probes_busy)?;
        note(
            round.notes,
            format_args!("anti_dpi_auto verification pending"),
        );
        selection.defer_retry(Instant::now().into_std());
        let index = self
            .attempts(address, verify)
            .await
            .inspect_err(|_| selection.defer_retry(Instant::now().into_std()))?;
        self.record(selection, address, round.checkpoint, index)
    }

    async fn attempts<F, V>(&self, address: SocketAddr, verify: V) -> io::Result<Option<usize>>
    where
        F: Future<Output = io::Result<()>>,
        V: Fn(Strategy, ResolvedLocation) -> F,
    {
        let mut target = ResolvedLocation::new(self.plan.target.clone());
        target.set_resolved(address);
        let mut attempted = false;
        for (index, profile) in self.plan.candidates.iter().enumerate() {
            match timeout(ATTEMPT_BUDGET, verify(profile.strategy, target.clone())).await {
                Ok(Ok(())) => return Ok(Some(index)),
                Ok(Err(error)) if skipped_before_dial(&error) => {}
                Ok(Err(error)) if !is_exhaustible(&error) => {
                    return Err(error);
                }
                Ok(Err(_)) | Err(_) => attempted = true,
            }
        }
        attempted.then_some(None).ok_or_else(no_winner)
    }

    fn record(
        &self,
        selection: &mut Selection<SocketAddr>,
        address: SocketAddr,
        checkpoint: NetworkCheckpoint,
        index: Option<usize>,
    ) -> io::Result<Choice> {
        if let Some(index) = index {
            let winner = Winner { address, index };
            self.publish(checkpoint, selection, |selection, now| {
                selection.record_success(winner, now)
            })?;
            return Ok(Choice::Verified(winner));
        }
        self.publish(checkpoint, selection, |selection, now| {
            selection.record_exhaustion(address, now)
        })?;
        self.fallback(address)
    }

    fn publish(
        &self,
        checkpoint: NetworkCheckpoint,
        selection: &mut Selection<SocketAddr>,
        record: impl FnOnce(&mut Selection<SocketAddr>, std::time::Instant),
    ) -> io::Result<()> {
        self.resources
            .network_revision()
            .if_current(checkpoint, || {
                if checkpoint.cacheable() {
                    record(selection, Instant::now().into_std());
                } else {
                    selection.clear_retry();
                }
            })
    }

    fn fallback(&self, address: SocketAddr) -> io::Result<Choice> {
        self.plan
            .fallback
            .as_ref()
            .map(|_| Choice::Fallback(address))
            .ok_or_else(no_winner)
    }
}

fn start_resolution(selection: &mut Selection<SocketAddr>) -> io::Result<()> {
    let now = Instant::now().into_std();
    let retry = selection.retry(now);
    if matches!(retry, Some(Retry::Hold)) {
        return Err(no_winner());
    }
    // An interrupted resolution cannot create a fallback record.
    if retry.is_none() {
        selection.defer_retry(now);
    }
    Ok(())
}
