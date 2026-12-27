use super::*;
use instant_acme::{ChallengeHandle, Order};
type OrderResponse = (Order, Option<ResponseMetadata>);
async fn invalid_order(
    source: &Source,
    config: &AcmeConfig,
    state: &mut State,
    order: &mut instant_acme::Order,
) -> instant_acme::Error {
    // Forget the terminal order before fetching diagnostics, even if those requests fail.
    if let Err(error) = clear_order(source, config, state) {
        return error;
    }
    if let Some(problem) = &order.state().error {
        return instant_acme::Error::Api(problem.clone());
    }
    authorization_error(order).await
}

async fn authorization_error(order: &mut Order) -> instant_acme::Error {
    let mut authorizations = order.authorizations();
    while let Some(Ok(authorization)) = authorizations.next().await {
        if authorization.status == AuthorizationStatus::Valid {
            continue;
        }
        if let Some(problem) = authorization
            .challenges
            .iter()
            .find_map(|challenge| challenge.error.clone())
        {
            return instant_acme::Error::Api(problem);
        }
    }
    instant_acme::Error::Str("order invalid")
}

struct Issuance<'a> {
    source: &'a Source,
    config: &'a AcmeConfig,
    state: &'a mut State,
    client: HttpClient,
    deadline: tokio::time::Instant,
    runtime: &'a RuntimeDns,
}
impl Scheduler {
    pub(super) async fn mandatory(
        &mut self,
        source: &Source,
        config: &AcmeConfig,
        state: &mut State,
    ) -> Result<Progress, Failure> {
        let client = self.client(config)?;
        let deadline = tokio::time::Instant::now() + ORDER_TIMEOUT;
        self.ensure_account(config, state, &client, deadline)
            .await?;
        let account = &self.account.as_ref().unwrap().0;
        Issuance {
            source,
            config,
            state,
            client,
            deadline,
            runtime: &self.runtime,
        }
        .run(account)
        .await
    }
}
impl Issuance<'_> {
    async fn run(mut self, account: &Account) -> Result<Progress, Failure> {
        let (mut order, mut response) = match self.state.order_url.clone() {
            Some(url) => self.resume(account, url).await?,
            None => self.create(account).await?,
        };
        if order.state().status == OrderStatus::Pending {
            self.defer_hint(response)?;
            self.prepare_challenges(&mut order).await?;
            return Ok(Progress::Pending);
        }
        self.source.challenges.write().clear();
        if order.state().status == OrderStatus::Ready {
            response = self.finalize(&mut order).await?;
        }
        self.finish(&mut order, response).await
    }
    async fn resume(&mut self, account: &Account, url: String) -> Result<OrderResponse, Failure> {
        let result = self
            .client
            .perform(self.deadline, account.order(url.clone()))
            .await;
        match result {
            Ok(value) => Ok(value),
            Err(failure) => {
                if failure.response.as_ref().is_some_and(|response| {
                    response.url == url && matches!(response.status.as_u16(), 404 | 410)
                }) {
                    clear_order(self.source, self.config, self.state).map_err(|error| Failure {
                        response: failure.response.clone(),
                        ..Failure::from(error)
                    })?;
                }
                Err(failure)
            }
        }
    }
    async fn create(&mut self, account: &Account) -> Result<OrderResponse, Failure> {
        self.source.challenges.write().clear();
        let identifiers = self.identifiers();
        let key = rcgen::KeyPair::generate()
            .map_err(|_| instant_acme::Error::Crypto)?
            .serialize_pem();
        let request = NewOrder::new(&identifiers);
        let (order, response) = self
            .client
            .perform(self.deadline, account.new_order(&request))
            .await?;
        let (state, config) = (&mut *self.state, self.config);
        state.order_url = Some(order.url().to_owned());
        state.order_key = Some(key);
        persist(config, state).map_err(|error| Failure {
            response: response.clone(),
            ..Failure::from(error)
        })?;
        Ok((order, response))
    }
    fn identifiers(&self) -> Vec<Identifier> {
        self.config
            .domains
            .iter()
            .cloned()
            .map(Identifier::Dns)
            .collect()
    }
    fn order_key(&self) -> Result<&str, instant_acme::Error> {
        self.state
            .order_key
            .as_deref()
            .ok_or(instant_acme::Error::Str("missing order key"))
    }
    async fn finalize(&self, order: &mut Order) -> Result<Option<ResponseMetadata>, Failure> {
        let config = self.config;
        let key =
            rcgen::KeyPair::from_pem(self.order_key()?).map_err(|_| instant_acme::Error::Crypto)?;
        let mut params = rcgen::CertificateParams::new(config.domains.clone())
            .map_err(|_| instant_acme::Error::Crypto)?;
        params.distinguished_name = rcgen::DistinguishedName::new();
        let csr = params
            .serialize_request(&key)
            .map_err(|_| instant_acme::Error::Crypto)?;
        let (_, response) = self
            .client
            .perform(self.deadline, order.finalize_csr(csr.der()))
            .await?;
        Ok(response)
    }
    async fn finish(
        &mut self,
        order: &mut Order,
        response: Option<ResponseMetadata>,
    ) -> Result<Progress, Failure> {
        match order.state().status {
            OrderStatus::Processing => {
                self.defer_hint(response)?;
                Ok(Progress::Pending)
            }
            OrderStatus::Invalid => Err(self.invalid(order, response).await),
            OrderStatus::Valid => self.install(order).await,
            _ => Err(instant_acme::Error::Str("unexpected order state").into()),
        }
    }
    async fn invalid(&mut self, order: &mut Order, response: Option<ResponseMetadata>) -> Failure {
        let Self {
            source,
            config,
            state,
            client,
            deadline,
            ..
        } = self;
        // Preserve the primary response before best-effort diagnostic requests.
        let (error, _) = client
            .perform(*deadline, async {
                Ok(invalid_order(source, config, state, order).await)
            })
            .await
            .unwrap_or_else(|failure| (*failure.error, None));
        Failure {
            error: Box::new(error),
            response,
        }
    }
    async fn install(&mut self, order: &mut Order) -> Result<Progress, Failure> {
        let (cert, _) = self
            .client
            .perform(self.deadline, order.certificate())
            .await?;
        let cert = cert.ok_or(instant_acme::Error::Str("no certificate received"))?;
        let material = Material::parse(&cert, self.order_key()?, &self.config.domains)?;
        let (state, config, source) = (&mut *self.state, self.config, self.source);
        state.certificate = Some(cert);
        state.private_key = state.order_key.take();
        state.order_url = None;
        state.ari_retry_at = 0;
        state.ari_renew_at = 0;
        defer(config, state, 0)?;
        source.publish(material);
        log::info!("Certificate source {} issued and persisted", source.name);
        Ok(Progress::Installed)
    }
    fn defer_hint(&mut self, response: Option<ResponseMetadata>) -> Result<(), Failure> {
        Scheduler::defer_hint(self.config, self.state, response)
    }
    async fn prepare_challenges(&mut self, order: &mut Order) -> Result<(), Failure> {
        let mut authorizations = order.authorizations();
        loop {
            let (authorization, response) = self
                .client
                .perform(self.deadline, async {
                    authorizations.next().await.transpose()
                })
                .await?;
            let Some(authorization) = authorization else {
                break;
            };
            self.authorize(authorization, response).await?;
        }
        Ok(())
    }
    async fn authorize(
        &mut self,
        mut authorization: instant_acme::AuthorizationHandle<'_>,
        response: Option<ResponseMetadata>,
    ) -> Result<(), Failure> {
        match authorization.status {
            AuthorizationStatus::Valid => return Ok(()),
            AuthorizationStatus::Pending => self.defer_hint(response)?,
            _ => return Err(self.invalid_authorization(&authorization, response)),
        }
        let kind = self.challenge_kind();
        let challenge = authorization
            .challenge(kind.clone())
            .ok_or(instant_acme::Error::Str(
                "CA did not offer configured challenge",
            ))?;
        self.handle_challenge(challenge, kind).await
    }
    fn invalid_authorization(
        &mut self,
        authorization: &instant_acme::AuthorizationHandle<'_>,
        response: Option<ResponseMetadata>,
    ) -> Failure {
        let error = clear_order(self.source, self.config, self.state)
            .err()
            .unwrap_or_else(|| {
                authorization
                    .challenges
                    .iter()
                    .find_map(|ch| ch.error.clone())
                    .map_or(
                        instant_acme::Error::Str("authorization not pending"),
                        instant_acme::Error::Api,
                    )
            });
        Failure {
            error: Box::new(error),
            response,
        }
    }
    fn challenge_kind(&self) -> ChallengeType {
        match self.config.challenge {
            ChallengeConfig::Http01 { .. } => ChallengeType::Http01,
            ChallengeConfig::TlsAlpn01 => ChallengeType::TlsAlpn01,
        }
    }
    async fn handle_challenge(
        &mut self,
        mut challenge: ChallengeHandle<'_>,
        kind: ChallengeType,
    ) -> Result<(), Failure> {
        self.check_challenge(&challenge)?;
        if challenge.status == ChallengeStatus::Valid {
            return Ok(());
        }
        self.publish(&challenge, kind)?;
        if challenge.status == ChallengeStatus::Pending {
            let ((), response) = self
                .client
                .perform(self.deadline, challenge.set_ready())
                .await?;
            self.defer_hint(response)?;
        }
        Ok(())
    }
    fn check_challenge(&mut self, challenge: &ChallengeHandle<'_>) -> Result<(), Failure> {
        if challenge.status == ChallengeStatus::Invalid {
            clear_order(self.source, self.config, self.state)?;
            return Err(challenge
                .error
                .clone()
                .map_or(
                    instant_acme::Error::Str("challenge invalid"),
                    instant_acme::Error::Api,
                )
                .into());
        }
        Ok(())
    }
    fn publish(&self, challenge: &ChallengeHandle<'_>, kind: ChallengeType) -> Result<(), Failure> {
        let domain = challenge.identifier().to_string();
        let token = challenge.token.clone();
        self.validate_challenge(&domain, &token)?;
        let authorization = challenge.key_authorization();
        let tls = if kind == ChallengeType::TlsAlpn01 {
            Some(self.tls_config(&domain, authorization.digest().as_ref())?)
        } else {
            None
        };
        let mut pending = self.source.challenges.write();
        pending.retain(|existing| existing.domain != domain);
        pending.push(challenge::Pending {
            domain,
            token,
            authorization: authorization.as_str().to_owned(),
            expires: Instant::now() + ORDER_TIMEOUT,
            tls,
        });
        Ok(())
    }
    fn tls_config(
        &self,
        domain: &str,
        digest: &[u8],
    ) -> Result<Arc<rustls::ServerConfig>, instant_acme::Error> {
        challenge::tls_config(domain, digest, self.runtime.clock().time_provider())
            .map_err(|error| instant_acme::Error::Other(Box::new(error)))
    }
    fn validate_challenge(&self, domain: &str, token: &str) -> Result<(), Failure> {
        if !self.config.domains.iter().any(|name| name == domain) {
            return Err(instant_acme::Error::Str("CA returned an unconfigured identifier").into());
        }
        if token.len() < 22
            || token.len() > 256
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(instant_acme::Error::Str("CA returned invalid challenge token").into());
        }
        Ok(())
    }
}
