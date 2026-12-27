use super::*;
use crate::resolver::NativeResolver;
use std::sync::atomic::AtomicUsize;

#[cfg(target_os = "linux")]
fn managed_network(
    bootstrap: &Arc<dyn crate::resolver::Resolver>,
    addresses: Vec<IpNetwork>,
) -> NtpNetwork {
    let policy = crate::socket_policy::LinuxSocketPolicy::new(
        "test0".into(),
        0x40000000,
        0x60000000,
        addresses,
        Vec::new(),
    )
    .unwrap();
    policy.set_bootstrap(bootstrap).unwrap();
    let egress = EgressSockets::ManagedLinux(policy);
    let resources = crate::resources::test_support::new_scope(Default::default());
    let clock = Arc::default();
    let factory = ClientTransportFactory::new(
        &resources,
        crate::thread_util::WorkerCount::STANDALONE,
        &clock,
        &egress,
    );
    let resolver = crate::dns::scoped_native_resolver(&factory);
    NtpNetwork { resolver, egress }
}

fn standalone_network(forbidden: Arc<[IpNetwork]>) -> NtpNetwork {
    NtpNetwork {
        resolver: crate::dns::real_only(Arc::new(NativeResolver::new()), forbidden),
        egress: EgressSockets::Standalone,
    }
}

async fn query(config: &NtpConfig, forbidden: Arc<[IpNetwork]>) -> Result<i64, QueryError> {
    super::query(config, &standalone_network(forbidden)).await
}

async fn query_addresses(addresses: &[SocketAddr], deadline: Instant) -> Result<i64, QueryError> {
    super::query_addresses(addresses, deadline, &EgressSockets::Standalone).await
}

async fn exchange(peer: SocketAddr) -> Result<i64, QueryError> {
    super::exchange(peer, &EgressSockets::Standalone).await
}

async fn start(
    prepared: &Prepared,
    runtime: &Arc<RuntimeClock>,
    forbidden: Arc<[IpNetwork]>,
) -> Running {
    prepared
        .start_with_network(runtime, standalone_network(forbidden))
        .await
}

type PacketMutation = fn(&mut Vec<u8>);

#[derive(Clone, Copy)]
enum Reply {
    Offset(i64),
    KissOfDeath([u8; 4]),
    Mutate(PacketMutation),
    Silent,
    WrongSource,
}

struct FakeServer {
    address: SocketAddr,
    reply: Arc<Mutex<Reply>>,
    requests: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl FakeServer {
    async fn new(reply: Reply) -> Self {
        Self::bind("127.0.0.1:0", reply).await
    }

    async fn bind(address: &str, reply: Reply) -> Self {
        let socket = UdpSocket::bind(address).await.unwrap();
        let address = socket.local_addr().unwrap();
        let state = Arc::new(Mutex::new(reply));
        let requests = Arc::new(AtomicUsize::new(0));
        let task = tokio::spawn(Self::serve(socket, state.clone(), requests.clone()));
        Self {
            address,
            reply: state,
            requests,
            task,
        }
    }

    async fn serve(socket: UdpSocket, state: Arc<Mutex<Reply>>, requests: Arc<AtomicUsize>) {
        let mut request = [0; 48];
        loop {
            let (count, peer) = socket.recv_from(&mut request).await.unwrap();
            assert_eq!(count, 48);
            requests.fetch_add(1, Ordering::Relaxed);
            let mode = *state.lock();
            if matches!(mode, Reply::Silent) {
                continue;
            }
            let reply = Self::response(&request, mode);
            if matches!(mode, Reply::WrongSource) {
                let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                other.send_to(&reply, peer).await.unwrap();
            } else {
                socket.send_to(&reply, peer).await.unwrap();
            }
        }
    }
    fn response(request: &[u8; 48], mode: Reply) -> Vec<u8> {
        let mut reply = vec![0; 48];
        reply[0] = 0x24;
        reply[1] = 1;
        reply[3] = (-20i8) as u8;
        reply[24..32].copy_from_slice(&request[40..48]);
        let offset = match mode {
            Reply::Offset(seconds) => seconds,
            _ => 0,
        };
        let stamp = server_timestamp(offset);
        reply[32..40].copy_from_slice(&stamp);
        reply[40..48].copy_from_slice(&stamp);
        if let Reply::Mutate(mutate) = mode {
            mutate(&mut reply);
        }
        if let Reply::KissOfDeath(code) = mode {
            refusal(&mut reply, code);
        }
        reply
    }
    fn config(&self) -> NtpConfig {
        NtpConfig {
            server: crate::address::NetLocation::from_ip_addr(
                self.address.ip(),
                self.address.port(),
            ),
            interval_secs: 60,
            timeout_secs: 1,
        }
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::Relaxed)
    }
}

fn server_timestamp(offset: i64) -> [u8; 8] {
    // Independent server time makes corrected-client feedback observable.
    let raw = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap();
    let seconds = (raw.as_secs() as i64 + 2_208_988_800 + offset) as u32;
    let fraction = (u64::from(raw.subsec_nanos()) << 32) / 1_000_000_000;
    ((u64::from(seconds) << 32) | fraction).to_be_bytes()
}

fn refusal(packet: &mut [u8], code: [u8; 4]) {
    packet[0] = 0xe4;
    packet[1] = 0;
    packet[12..16].copy_from_slice(&code);
    packet[32..48].fill(0);
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[test]
fn ntp_error_messages_distinguish_network_failures_from_invalid_responses() {
    assert_eq!(
        QueryError::Protocol(sntpc::Error::Network).to_string(),
        "NTP socket send/receive failed"
    );
    assert_eq!(
        QueryError::Protocol(sntpc::Error::IncorrectPayload).to_string(),
        "invalid NTP response: IncorrectPayload"
    );
    assert_eq!(
        QueryError::Io(io::Error::other("socket creation failed")).to_string(),
        "socket creation failed"
    );
}

#[tokio::test]
async fn positive_and_negative_offsets_use_raw_time_on_each_exchange() {
    for seconds in [600, -600] {
        let server = FakeServer::new(Reply::Offset(seconds)).await;
        for _ in 0..2 {
            let offset = query(&server.config(), Arc::from([])).await.unwrap();
            assert!(offset.abs_diff(seconds * 1_000_000) < 250_000, "{offset}");
        }
        assert_eq!(server.requests(), 2);
    }
}

mod timing;
#[tokio::test]
async fn server_processing_time_does_not_bias_the_offset() {
    timing::processing_delay().await;
}

#[tokio::test]
async fn silent_addresses_share_the_deadline_without_starving_failover() {
    for reply in [Reply::Offset(600), Reply::Silent] {
        let first = FakeServer::new(Reply::Silent).await;
        let second = FakeServer::new(reply).await;
        let deadline = Instant::now() + Duration::from_secs(1);
        let result = timeout_at(
            deadline + Duration::from_millis(500),
            query_addresses(&[first.address, second.address], deadline),
        )
        .await
        .expect("address attempts exceeded the shared deadline");
        if matches!(reply, Reply::Silent) {
            assert!(
                matches!(result, Err(QueryError::Io(error)) if error.kind() == io::ErrorKind::TimedOut)
            );
        } else {
            assert!(result.unwrap().abs_diff(600_000_000) < 250_000);
        }
        assert_eq!(first.requests(), 1);
        assert_eq!(second.requests(), 1);
    }
}

#[tokio::test]
async fn ntp_exchange_supports_ipv6() {
    let server = FakeServer::bind("[::1]:0", Reply::Offset(600)).await;
    let offset = query(&server.config(), Arc::from([])).await.unwrap();
    assert!(offset.abs_diff(600_000_000) < 250_000, "{offset}");
}

#[tokio::test]
async fn ntp_exchange_accepts_legacy_response_versions() {
    let versions: &[PacketMutation] = &[
        |packet| packet[0] = (1 << 3) | 4,
        |packet| packet[0] = (2 << 3) | 4,
        |packet| packet[0] = (3 << 3) | 4,
    ];
    for (index, mutate) in versions.iter().enumerate() {
        let server = FakeServer::new(Reply::Mutate(*mutate)).await;
        let offset = query(&server.config(), Arc::from([]))
            .await
            .unwrap_or_else(|error| panic!("NTPv{}: {error}", index + 1));
        assert!(offset.abs_diff(0) < 250_000, "{offset}");
        assert_eq!(server.requests(), 1);
    }
}

mod malformed;
#[tokio::test]
async fn malformed_responses_never_produce_offsets() {
    malformed::responses().await;
}
#[tokio::test]
async fn malformed_refusals_allow_failover_and_keep_polling() {
    malformed::refusals().await;
}
#[tokio::test]
async fn timeout_wrong_source_and_resolved_range_guards() {
    malformed::guards().await;
}

#[test]
fn raw_timestamp_failure_is_latched_across_generator_copies() {
    let invalid = AtomicBool::new(false);
    let mut clock = RawClock {
        sample: Duration::ZERO,
        invalid: &invalid,
    };
    clock.capture(SystemTime::UNIX_EPOCH + Duration::new(123, 456_000));
    assert_eq!(clock.timestamp_sec(), 123);
    assert_eq!(clock.timestamp_subsec_micros(), 456);
    let mut copy = clock;
    copy.capture(SystemTime::UNIX_EPOCH - Duration::from_secs(1));
    clock.capture(SystemTime::now());
    assert!(invalid.load(Ordering::Relaxed));
}

mod lifecycle;
#[tokio::test]
async fn lifecycle_reuses_deadlines_retains_offsets_and_restores_publication() {
    lifecycle::publication().await;
}
#[tokio::test]
async fn worker_refreshes_on_retained_deadline_and_stops_on_drop() {
    lifecycle::worker().await;
}

#[cfg(all(unix, feature = "ffi"))]
fn failing_egress() -> EgressSockets {
    EgressSockets::required(Arc::new(crate::tun::FnSocketProtector::new(|_| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "test protection failed",
        ))
    })))
}
#[cfg(all(unix, feature = "ffi"))]
#[tokio::test]
async fn ntp_protector_failure_sends_no_datagram() {
    let server = FakeServer::new(Reply::Offset(600)).await;
    let egress = failing_egress();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let clock = Arc::new(RuntimeClock::default());
    let transport = ClientTransportFactory::new(
        &resources,
        crate::thread_util::WorkerCount::STANDALONE,
        &clock,
        &egress,
    );
    let network = NtpNetwork::new(&transport, Arc::from([]));
    let result = super::query(&server.config(), &network).await;
    assert!(
        matches!(result, Err(QueryError::Io(error)) if error.kind() == io::ErrorKind::PermissionDenied)
    );
    assert_eq!(server.requests(), 0);
}

mod steps;
#[tokio::test]
async fn clock_steps_reject_samples_but_cannot_mask_correlated_refusals() {
    steps::clock_steps().await;
}

#[cfg(target_os = "linux")]
mod managed;
#[cfg(target_os = "linux")]
#[tokio::test]
async fn ntp_managed_resolution_failure_does_not_fall_back_to_native() {
    managed::no_fallback().await;
}
#[cfg(target_os = "linux")]
#[tokio::test(start_paused = true)]
async fn ntp_deadline_cancels_pending_dns_resolution() {
    managed::deadline().await;
}
#[cfg(target_os = "linux")]
#[tokio::test]
async fn ntp_resolved_tun_subnet_is_rejected_before_socket_creation() {
    managed::subnet().await;
}

mod reload;
#[tokio::test]
async fn ntp_changed_settings_inherit_the_last_active_sample() {
    reload::changed().await;
}
#[tokio::test]
async fn ntp_status_codes_control_address_failover() {
    reload::status_codes().await;
}
#[tokio::test]
async fn ntp_non_refusal_codes_retain_samples_and_retry_after_reload() {
    reload::retry().await;
}
#[tokio::test]
async fn kiss_of_death_with_zero_timestamps_stops_polling_across_reload() {
    reload::refusal().await;
}
