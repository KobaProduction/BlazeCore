use super::*;
use sntpc::Error::*;
const RESPONSES: &[(PacketMutation, sntpc::Error)] = &[
    (|p| p.truncate(47), IncorrectPayload),
    (|p| p.resize(49, 0), IncorrectPayload),
    (|p| p.resize(2048, 0), IncorrectPayload),
    (|p| p[24] ^= 1, IncorrectOriginTimestamp),
    (|p| p[0] = 0x23, IncorrectMode),
    (|p| p[0] = 4, IncorrectResponseVersion),
    (|p| p[0] = (5 << 3) | 4, IncorrectResponseVersion),
    (|p| p[0] |= 0xc0, UnsynchronizedClock),
    (|p| p[1] = 16, IncorrectStratumHeaders),
    (|p| p[32..40].fill(0), InvalidTimestamp),
    (|p| p[40..48].fill(0), InvalidTimestamp),
    (
        |p| p[8..12].copy_from_slice(&(16u32 << 16).to_be_bytes()),
        ExcessiveRootDistance,
    ),
    (
        |p| {
            let transmit = u64::from_be_bytes(p[40..48].try_into().unwrap());
            p[16..24].copy_from_slice(&transmit.wrapping_add(1 << 32).to_be_bytes());
        },
        BackwardReferenceTimestamp,
    ),
];
pub(super) async fn responses() {
    for (index, (mutate, expected)) in RESPONSES.iter().enumerate() {
        let server = FakeServer::new(Reply::Mutate(*mutate)).await;
        let error = query(&server.config(), Arc::from([])).await.unwrap_err();
        assert!(
            matches!(error, QueryError::Protocol(actual) if actual == *expected),
            "case {index}: expected {expected:?}, got {error:?}"
        );
    }
}
const REFUSALS: &[(PacketMutation, sntpc::Error)] = &[
    (
        |p| {
            refusal(p, *b"DENY");
            p[0] = 0xc4;
        },
        IncorrectResponseVersion,
    ),
    (
        |p| {
            refusal(p, *b"DENY");
            p[0] = 0xec;
        },
        IncorrectResponseVersion,
    ),
    (
        |p| {
            refusal(p, *b"DENY");
            p[0] = 0xe3;
        },
        IncorrectMode,
    ),
    (
        |p| {
            refusal(p, *b"DENY");
            p[24] ^= 1;
        },
        IncorrectOriginTimestamp,
    ),
    (
        |p| {
            refusal(p, *b"DENY");
            p.resize(49, 0);
        },
        IncorrectPayload,
    ),
];
pub(super) async fn refusals() {
    for (index, (mutate, expected)) in REFUSALS.iter().enumerate() {
        let first = FakeServer::new(Reply::Mutate(*mutate)).await;
        let second = FakeServer::new(Reply::Offset(600)).await;
        let config = first.config();
        let error = query(&config, Arc::from([])).await.unwrap_err();
        assert!(
            matches!(error, QueryError::Protocol(actual) if actual == *expected),
            "case {index}: expected {expected:?}, got {error:?}"
        );
        check_polling(config, index).await;
        check_failover(&first, &second, index).await;
    }
}
async fn check_polling(config: NtpConfig, index: usize) {
    let prepared = Prepared::new(Some(config.clone()), None);
    let started = Instant::now();
    refresh(&config, &prepared.state, &standalone_network(Arc::from([]))).await;
    let interval = Duration::from_secs(config.interval_secs);
    let due = prepared.state.schedule.lock().next.unwrap();
    assert!(
        (started + interval..=Instant::now() + interval).contains(&due),
        "case {index}"
    );
}
async fn check_failover(first: &FakeServer, second: &FakeServer, index: usize) {
    let deadline = Instant::now() + Duration::from_secs(1);
    let offset = timeout_at(
        deadline,
        query_addresses(&[first.address, second.address], deadline),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        offset.abs_diff(600_000_000) < 250_000,
        "case {index}: {offset}"
    );
    assert_eq!(first.requests(), 3);
    assert_eq!(second.requests(), 1);
}
pub(super) async fn guards() {
    check_timeout_guards().await;
    let server = FakeServer::new(Reply::Offset(600)).await;
    check_ranges(&server).await;
    let unspecified = SocketAddr::from(([0, 0, 0, 0], server.address.port()));
    check_unspecified(unspecified).await;
    assert_eq!(server.requests(), 0);
    let offset = query_addresses(
        &[unspecified, server.address],
        Instant::now() + Duration::from_secs(1),
    )
    .await
    .unwrap();
    assert!(offset.abs_diff(600_000_000) < 250_000, "{offset}");
    assert_eq!(server.requests(), 1);
}
async fn check_ranges(server: &FakeServer) {
    let ranges: Arc<[IpNetwork]> =
        vec!["127.0.0.0/8".parse().unwrap(), "::1/128".parse().unwrap()].into();
    assert!(query(&server.config(), ranges.clone()).await.is_err());
    let mut config = server.config();
    config.server = crate::address::NetLocation::from_str(
        &format!("localhost:{}", server.address.port()),
        None,
    )
    .unwrap();
    assert!(query(&config, ranges).await.is_err());
}
async fn check_unspecified(unspecified: SocketAddr) {
    let error = query_addresses(&[unspecified], Instant::now() + Duration::from_secs(1))
        .await
        .unwrap_err();
    assert!(
        matches!(&error, QueryError::Io(error) if error.kind() == io::ErrorKind::InvalidInput),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .contains("server must be a unicast address")
    );
}

async fn check_timeout_guards() {
    for reply in [Reply::Silent, Reply::WrongSource] {
        let server = FakeServer::new(reply).await;
        let result = query(&server.config(), Arc::from([])).await;
        assert!(
            matches!(result, Err(QueryError::Io(error)) if error.kind() == io::ErrorKind::TimedOut)
        );
    }
}
