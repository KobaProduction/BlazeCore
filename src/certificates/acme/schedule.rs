use super::*;
use rustls::sign::CertifiedKey;

struct Window {
    start: i64,
    end: i64,
    delay: Duration,
    response: Option<ResponseMetadata>,
}

impl Scheduler {
    #[cfg(test)]
    pub(super) fn new() -> Self {
        Self::with_runtime(test_runtime())
    }

    pub(super) fn with_runtime(runtime: Arc<RuntimeDns>) -> Self {
        Self {
            runtime,
            client: None,
            account: None,
            backoff: 60,
        }
    }

    pub(super) fn defer_hint(
        config: &AcmeConfig,
        state: &mut State,
        response: Option<ResponseMetadata>,
    ) -> Result<(), Failure> {
        let hint = response_deadline(&response);
        if hint > now() && hint > state.retry_at {
            // Preserve each workflow hint before a later operation can fail or be cancelled.
            defer(config, state, hint).map_err(|error| Failure {
                response,
                ..Failure::from(error)
            })?;
        }
        Ok(())
    }

    fn failure(
        &mut self,
        source: &Source,
        config: &AcmeConfig,
        state: Option<&mut State>,
        failure: Failure,
    ) -> Turn {
        self.account = None;
        let jitter = rand::random::<u64>() % (self.backoff / 4 + 1);
        let delay = Duration::from_secs((self.backoff + jitter).min(6 * 3600));
        self.backoff = (self.backoff * 2).min(6 * 3600);
        let wake_at = retry_time(delay)
            .max(response_deadline(&failure.response))
            .max(state.as_ref().map_or(0, |state| state.retry_at));
        record_failure(source, config, state, &failure, wake_at);
        Turn {
            wake_at,
            outcome: Err(*failure.error),
        }
    }
    pub(super) async fn ensure_account(
        &mut self,
        config: &AcmeConfig,
        state: &mut State,
        client: &HttpClient,
        deadline: tokio::time::Instant,
    ) -> Result<(), Failure> {
        if self
            .account
            .as_ref()
            .is_some_and(|(_, created)| created.elapsed() < ORDER_TIMEOUT)
        {
            return Ok(());
        }
        self.account = None;
        let (account, _) = client
            .perform(deadline, account(config, state, client.clone()))
            .await?;
        self.account = Some((account, Instant::now()));
        Ok(())
    }

    fn expire_challenges(source: &Source) {
        source
            .challenges
            .write()
            .retain(|pending| pending.expires > Instant::now());
    }
    pub(super) async fn turn(&mut self, source: &Arc<Source>, config: &AcmeConfig) -> Turn {
        Self::expire_challenges(source);
        let mut state =
            match load(config).and_then(|state| state.map_or_else(|| initial_state(config), Ok)) {
                Ok(state) => state,
                Err(error) => return self.failure(source, config, None, error.into()),
            };
        if let Err(error) = recover(source, config, &state) {
            return self.failure(source, config, Some(&mut state), error.into());
        }
        if state.retry_at > now() {
            return Turn {
                wake_at: state.retry_at,
                outcome: Ok(Progress::Deferred),
            };
        }
        self.resume(source, config, &mut state).await
    }
    async fn resume(&mut self, source: &Source, config: &AcmeConfig, state: &mut State) -> Turn {
        let renewal = state.renewal_deadline(renewal_time(source));
        let mandatory = state.order_url.is_some() || source.current().is_none() || now() >= renewal;
        if !mandatory && now() < state.ari_retry_at && config.contacts == state.contacts {
            self.account = None;
            self.backoff = 60;
            return Turn {
                wake_at: renewal.min(state.ari_retry_at),
                outcome: Ok(Progress::Idle),
            };
        }
        if !mandatory {
            return self.ari(source, config, state, renewal).await;
        }
        let result = self.mandatory(source, config, state).await;
        self.complete(source, config, state, result)
    }
    fn complete(
        &mut self,
        source: &Source,
        config: &AcmeConfig,
        state: &mut State,
        result: Result<Progress, Failure>,
    ) -> Turn {
        match result {
            Ok(Progress::Installed) => {
                self.account = None;
                self.backoff = 60;
                Turn {
                    wake_at: now() + 60,
                    outcome: Ok(Progress::Installed),
                }
            }
            Ok(Progress::Pending) => self.pending(source, config, state),
            Ok(_) => unreachable!("mandatory work installs a certificate or awaits an order"),
            Err(failure) => self.failure(source, config, Some(state), failure),
        }
    }
    fn pending(&mut self, source: &Source, config: &AcmeConfig, state: &mut State) -> Turn {
        let wake_at = state.retry_at.max(retry_time(POLL_INTERVAL));
        if let Err(error) = defer(config, state, wake_at) {
            return self.failure(source, config, Some(state), error.into());
        }
        Turn {
            wake_at,
            outcome: Ok(Progress::Pending),
        }
    }
    pub(super) fn client(&mut self, config: &AcmeConfig) -> io::Result<HttpClient> {
        if self.client.is_none() {
            self.client = Some(HttpClient::with_runtime(
                client_tls_at(
                    config.ca_cert.as_deref(),
                    self.runtime.clock().time_provider(),
                )?,
                config,
                self.runtime.clone(),
            ));
        }
        Ok(self.client.as_ref().unwrap().clone())
    }

    async fn ari(
        &mut self,
        source: &Source,
        config: &AcmeConfig,
        state: &mut State,
        renewal: i64,
    ) -> Turn {
        let probe_due = now() >= state.ari_retry_at;
        if probe_due {
            state.ari_retry_at = now().saturating_add(MAINTENANCE_INTERVAL.as_secs() as i64);
        }
        let current = source.current();
        let probe = Probe { renewal, probe_due };
        let result = self.probe(config, state, current.as_deref(), probe).await;
        self.account = None;
        match result {
            Ok(Some(window)) => state.apply_window(window, current.as_deref()),
            Ok(None) => {}
            Err(failure) => state.probe_failed(source, failure),
        }
        finish_probe(source, config, state, renewal)
    }
    async fn probe(
        &mut self,
        config: &AcmeConfig,
        state: &mut State,
        current: Option<&CertifiedKey>,
        probe: Probe,
    ) -> Result<Option<Window>, Failure> {
        let Probe { renewal, probe_due } = probe;
        persist(config, state)?;
        let current = current.ok_or(instant_acme::Error::Str("no current certificate"))?;
        let client = self.client(config)?;
        // Optional setup and ARI cannot run past the next mandatory renewal.
        let budget =
            Duration::from_secs(renewal.saturating_sub(now()).max(0) as u64).min(ORDER_TIMEOUT);
        let deadline = tokio::time::Instant::now() + budget;
        self.ensure_account(config, state, &client, deadline)
            .await?;
        if !probe_due {
            return Ok(None);
        }
        self.fetch_window(current, &client, deadline)
            .await
            .map(Some)
    }
    async fn fetch_window(
        &self,
        current: &CertifiedKey,
        client: &HttpClient,
        deadline: tokio::time::Instant,
    ) -> Result<Window, Failure> {
        let id = instant_acme::CertificateIdentifier::try_from(&current.cert[0])
            .map_err(|_| instant_acme::Error::Unsupported("certificate renewal identifier"))?;
        let account = &self.account.as_ref().unwrap().0;
        let ((info, delay), response) = client.perform(deadline, account.renewal_info(&id)).await?;
        let start = info.suggested_window.start.unix_timestamp();
        let end = info.suggested_window.end.unix_timestamp();
        Ok(Window {
            start,
            end,
            delay,
            response,
        })
    }
}
struct Probe {
    renewal: i64,
    probe_due: bool,
}
impl State {
    fn apply_window(&mut self, window: Window, current: Option<&CertifiedKey>) {
        let Window {
            start,
            end,
            delay,
            response,
        } = window;
        self.ari_retry_at =
            retry_time(delay.max(Duration::from_secs(60))).max(response_deadline(&response));
        if end > start
            && let Some(current) = current
        {
            let offset = u64::from_be_bytes(
                aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, current.cert[0].as_ref())
                    .as_ref()[..8]
                    .try_into()
                    .unwrap(),
            );
            self.ari_renew_at = start.saturating_add((offset % (end - start) as u64) as i64);
        }
    }
    fn probe_failed(&mut self, source: &Source, failure: Failure) {
        self.ari_retry_at = self.ari_retry_at.max(response_deadline(&failure.response));
        if !matches!(*failure.error, instant_acme::Error::Unsupported(_)) {
            log::error!(
                "Certificate source {} ARI check failed: {}; ordinary renewal remains scheduled",
                source.name,
                failure_message(&failure.error)
            );
        }
    }
    fn renewal_deadline(&self, renewal: i64) -> i64 {
        if self.ari_renew_at == 0 {
            renewal
        } else {
            renewal.min(self.ari_renew_at)
        }
    }
}
fn finish_probe(source: &Source, config: &AcmeConfig, state: &State, renewal: i64) -> Turn {
    if let Err(error) = persist(config, state) {
        log::error!(
            "Certificate source {} could not persist ARI state: {}",
            source.name,
            state_error(config, error)
        );
    }
    let renewal = state.renewal_deadline(renewal);
    Turn {
        wake_at: renewal.min(state.ari_retry_at),
        outcome: Ok(Progress::Idle),
    }
}
fn recover(source: &Source, config: &AcmeConfig, state: &State) -> io::Result<()> {
    // Recover a rename that succeeded before its directory sync or publication failed.
    if let (Some(cert), Some(key)) = (&state.certificate, &state.private_key)
        && let Ok(material) = Material::parse(cert, key, &config.domains)
        && source
            .material
            .read()
            .as_ref()
            .is_none_or(|current| current.digest != material.digest)
    {
        persist(config, state)?;
        source.publish(material);
    }
    Ok(())
}
fn record_failure(
    source: &Source,
    config: &AcmeConfig,
    state: Option<&mut State>,
    failure: &Failure,
    wake_at: i64,
) {
    let reason = failure_message(&failure.error);
    log::error!(
        "Certificate source {} ACME attempt failed (state_dir '{}'): {reason}; retry in {} seconds; retaining last good certificate",
        source.name,
        config.state_dir.display(),
        wake_at.saturating_sub(now())
    );
    if let Some(state) = state
        && let Err(error) = defer(config, state, wake_at)
    {
        log::error!(
            "Certificate source {} could not persist retry state: {}",
            source.name,
            state_error(config, error)
        );
    }
}
