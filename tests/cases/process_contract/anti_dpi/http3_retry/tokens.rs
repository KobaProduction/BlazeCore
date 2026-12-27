use super::*;

fn validation_origin(ip: IpAddr, clock: &Arc<ValidationClock>) -> (quinn::Endpoint, String) {
    origin_configured(ip, |server| {
        let mut validation = ValidationTokenConfig::default();
        validation
            .sent(1)
            .lifetime(Duration::from_secs(1))
            .log(Arc::new(ValidationTokenLog::default()));
        server
            .validation_token_config(validation)
            .time_source(clock.clone());
    })
}

pub(super) async fn expired_token_setup() -> (quinn::Endpoint, quinn::Endpoint, RetryRelay) {
    let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let clock = Arc::new(ValidationClock::default());
    let (origin, ca) = validation_origin(ip, &clock);
    let tokens = Arc::new(CapturedValidationToken::default());
    let endpoint = client_configured(&ca, NamedGroup::X25519, ip, Some(tokens.clone()), |_| {});
    let token = timeout(
        FIXTURE_TIMEOUT,
        capture_validation_token(&origin, &endpoint, &tokens),
    )
    .await
    .expect("the trusted origin did not issue a validation token");
    // Expire only the genuine NEW_TOKEN. The new Retry is issued at the new time.
    clock.expired.store(true, Ordering::Relaxed);

    let mut observation = RetryRelay::new(1, Some(1));
    observation.cold_token = token;
    (origin, endpoint, observation)
}

async fn capture_validation_token(
    origin: &quinn::Endpoint,
    client: &quinn::Endpoint,
    tokens: &CapturedValidationToken,
) -> Bytes {
    let connect = client
        .connect(origin.local_addr().unwrap(), PROTECTED)
        .unwrap();
    let accept = async {
        let incoming = origin.accept().await.unwrap();
        assert!(!incoming.remote_address_validated());
        assert_eq!(incoming.remote_address(), client.local_addr().unwrap());
        incoming.await.unwrap()
    };
    let (connected, _server) = tokio::join!(connect, accept);
    let _client = connected.unwrap();
    tokens.received.notified().await;
    tokens.token.lock().unwrap().as_ref().unwrap().clone()
}

#[derive(Default)]
struct CapturedValidationToken {
    token: Mutex<Option<Bytes>>,
    received: Notify,
}

impl TokenStore for CapturedValidationToken {
    fn insert(&self, server_name: &str, token: Bytes) {
        assert_eq!(server_name, PROTECTED);
        assert!(!token.is_empty());
        // The test compares the server-issued bytes in memory and never logs them.
        *self.token.lock().unwrap() = Some(token);
        self.received.notify_one();
    }

    fn take(&self, server_name: &str) -> Option<Bytes> {
        assert_eq!(server_name, PROTECTED);
        self.token.lock().unwrap().take()
    }
}

#[derive(Default)]
struct ValidationTokenLog(Mutex<HashSet<u128>>);

impl TokenLog for ValidationTokenLog {
    fn check_and_insert(
        &self,
        nonce: u128,
        _: SystemTime,
        _: Duration,
    ) -> Result<(), TokenReuseError> {
        self.0
            .lock()
            .unwrap()
            .insert(nonce)
            .then_some(())
            .ok_or(TokenReuseError)
    }
}

#[derive(Default)]
struct ValidationClock {
    expired: AtomicBool,
}

impl TimeSource for ValidationClock {
    fn now(&self) -> SystemTime {
        let seconds = if self.expired.load(Ordering::Relaxed) {
            3
        } else {
            1
        };
        SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
    }
}
