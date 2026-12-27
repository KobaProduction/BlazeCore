use super::*;

type AnswerCase = (&'static str, RecordType, &'static [&'static str]);
const CASES: &[AnswerCase] = &[
    ("PrOxY.TeSt.", RecordType::A, &["192.0.2.2", "192.0.2.1"]),
    (
        "proxy.test.",
        RecordType::AAAA,
        &["2001:db8::2", "2001:db8::1"],
    ),
    ("v4.test.", RecordType::AAAA, &[]),
    ("v6.test.", RecordType::A, &[]),
];

pub(super) async fn answers() {
    let fallback = Arc::new(Fallback::default());
    let resolver = mapped(&fallback);
    for &(name, kind, expected) in CASES {
        check(&resolver, name, kind, expected).await;
    }
    assert_eq!(fallback.exchanges.load(Ordering::SeqCst), 0);
    assert_eq!(fallback.deadlines.load(Ordering::SeqCst), 0);
    pass_through(&resolver).await;
    assert_eq!(fallback.exchanges.load(Ordering::SeqCst), 3);
    assert_eq!(fallback.deadlines.load(Ordering::SeqCst), 3);
}
fn mapped(fallback: &Arc<Fallback>) -> Arc<dyn Resolver> {
    HostsResolver::wrap(
        Arc::new(hosts(
            r#"{
  "proxy.test": [
    "192.0.2.2",
    "2001:db8::2",
    "192.0.2.1",
    "2001:db8::1",
    "192.0.2.2",
    "2001:db8::2"
  ],
  "v4.test": "192.0.2.3",
  "v6.test": "2001:db8::3"
}"#,
        )),
        fallback.clone(),
    )
}
async fn check(resolver: &Arc<dyn Resolver>, name: &str, kind: RecordType, expected: &[&str]) {
    let expected: Vec<IpAddr> = expected.iter().map(|ip| ip.parse().unwrap()).collect();
    let mut query = request(name, kind);
    query.edns = Some(Edns::new());
    query.edns.as_mut().unwrap().set_dnssec_ok(true);
    let bytes = query.to_vec().unwrap();
    for reply in [
        resolver.exchange(bytes.clone()).await.unwrap(),
        resolver
            .exchange_with_deadline(bytes, tokio::time::Instant::now() + Duration::from_secs(1))
            .await
            .unwrap(),
    ] {
        let answer = Message::from_vec(&reply).unwrap();
        addresses(&answer, &expected);
        metadata(answer, &query, kind);
    }
}
fn addresses(answer: &Message, expected: &[IpAddr]) {
    let addresses: Vec<_> = answer
        .answers
        .iter()
        .map(|record| match record.data {
            RData::A(ip) => IpAddr::V4(ip.0),
            RData::AAAA(ip) => IpAddr::V6(ip.0),
            _ => panic!("unexpected record: {record:?}"),
        })
        .collect();
    assert_eq!(addresses, expected);
}
fn metadata(answer: Message, query: &Message, kind: RecordType) {
    assert_eq!(answer.queries, query.queries);
    assert_eq!(
        answer.queries[0].name.to_ascii(),
        query.queries[0].name.to_ascii()
    );
    assert_eq!(answer.metadata.id, 123);
    assert_eq!(answer.metadata.response_code, ResponseCode::NoError);
    assert!(answer.metadata.recursion_desired && answer.metadata.checking_disabled);
    assert!(answer.metadata.recursion_available);
    assert!(!answer.metadata.authentic_data && !answer.metadata.authoritative);
    assert!(answer.edns.unwrap().flags().dnssec_ok);
    assert!(
        answer
            .answers
            .iter()
            .all(|record| record.ttl == 60 && record.record_type() == kind)
    );
}
async fn pass_through(resolver: &Arc<dyn Resolver>) {
    for (name, kind) in [
        ("other.test", RecordType::A),
        ("proxy.test", RecordType::TXT),
        ("proxy.test", RecordType::HTTPS),
    ] {
        let bytes = request(name, kind).to_vec().unwrap();
        assert_eq!(resolver.exchange(bytes.clone()).await.unwrap(), bytes);
        assert_eq!(
            resolver
                .exchange_with_deadline(bytes.clone(), tokio::time::Instant::now())
                .await
                .unwrap(),
            bytes
        );
    }
}
