use super::*;
async fn exchange(stream: &mut Box<dyn AsyncMessageStream>, request: &[u8]) -> Message {
    futures::future::poll_fn(|cx| Pin::new(&mut **stream).poll_write_message(cx, request))
        .await
        .unwrap();
    futures::future::poll_fn(|cx| Pin::new(&mut **stream).poll_flush_message(cx))
        .await
        .unwrap();
    let mut bytes = [0; 4096];
    let mut buf = ReadBuf::new(&mut bytes);
    futures::future::poll_fn(|cx| Pin::new(&mut **stream).poll_read_message(cx, &mut buf))
        .await
        .unwrap();
    Message::from_vec(buf.filled()).unwrap()
}

#[tokio::test]
async fn local_dns_precedes_blocks_restoration_and_hostname_resolution() {
    let real: Arc<dyn Resolver> = Arc::new(RealDns);
    let context = Arc::new(DnsContext::new(Default::default(), real.clone()).unwrap());
    let selector = ClientProxySelector::new(Vec::new())
        .with_fake_dns_context(Some(context))
        .unwrap();
    for wire in ["198.18.0.1:53", "unresolvable.invalid:53", "192.0.2.1:53"] {
        check_dns_wire(&selector, &real, wire).await;
    }
    reject_ip_reply(&selector, &real).await;
}

async fn check_dns_wire(selector: &ClientProxySelector, real: &Arc<dyn Resolver>, wire: &str) {
    let wire = NetLocation::from_str(wire, None).unwrap();
    let mut setup = connect_prepared_udp(
        selector,
        selector.prepare(wire.clone().into()).unwrap(),
        real,
        false,
        None,
    )
    .await
    .unwrap();
    assert_eq!(setup.reply_identity, wire);
    check_replies(&mut setup.stream).await;
}
async fn check_replies(stream: &mut Box<dyn AsyncMessageStream>) {
    for kind in [RecordType::A, RecordType::TXT, RecordType::A] {
        let response = exchange(stream, &query(kind)).await;
        assert_eq!(response.metadata.id, 42);
        if kind == RecordType::A {
            assert_eq!(response.answers.len(), 1);
        } else {
            assert_eq!(response.metadata.response_code, ResponseCode::NoError);
            assert!(response.answers.is_empty());
        }
    }
}

#[derive(Debug)]
struct NoUpstream;
impl Resolver for NoUpstream {
    fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
        panic!("blocked domain leaked to DNS resolution")
    }
    fn exchange(&self, _: Vec<u8>) -> DnsExchangeFuture {
        panic!("blocked query forwarded upstream")
    }
}

#[tokio::test]
async fn intercepted_block_never_forwards_a_dns_query() {
    let rule = ConnectRule::new(
        vec![NetLocationMask::from("test.example").unwrap()],
        ConnectAction::Block,
    );
    let selector =
        ClientProxySelector::new(vec![rule]).with_dns_interception(Arc::new(NoUpstream), true);
    let wire = NetLocation::from_str("192.0.2.1:53", None).unwrap();
    let IngressTarget::LocalDns { context, .. } = selector.prepare(wire.into()).unwrap() else {
        panic!("expected local interception")
    };
    for tcp in [false, true] {
        assert_blocked(&context, tcp).await;
    }
}

async fn assert_blocked(context: &DnsContext, tcp: bool) {
    use RecordType::{A, AAAA, HTTPS, SVCB, TXT};
    for kind in [A, AAAA, HTTPS, SVCB, TXT] {
        let reply = context.exchange(query(kind), tcp).await.unwrap().unwrap();
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.metadata.response_code, ResponseCode::Refused);
        assert!(reply.answers.is_empty());
    }
}

async fn reject_ip_reply(selector: &ClientProxySelector, real: &Arc<dyn Resolver>) {
    let target = selector
        .prepare(
            NetLocation::from_str("unresolvable.invalid:53", None)
                .unwrap()
                .into(),
        )
        .unwrap();
    assert!(
        connect_prepared_udp(selector, target, real, true, None)
            .await
            .is_err(),
        "IP-only reply protocols must resolve a hostname or fail explicitly"
    );
}
fn protocol_selector(resolver: &Arc<dyn Resolver>) -> ClientProxySelector {
    let context = Arc::new(DnsContext::new(Default::default(), resolver.clone()).unwrap());
    let predicate = Compiler::default()
        .compile(Expression::Not(Box::new(Expression::Protocol(vec![
            Protocol::Stun,
        ]))))
        .unwrap();
    ClientProxySelector::new(vec![ConnectRule::compiled(
        predicate,
        false,
        ConnectAction::Block,
    )])
    .with_fake_dns_context(Some(context))
    .unwrap()
}

#[tokio::test(start_paused = true)]
async fn local_dns_with_protocol_rules_does_not_wait_for_a_datagram() {
    let resolver: Arc<dyn Resolver> = Arc::new(RealDns);
    let selector = protocol_selector(&resolver);
    assert!(selector.has_protocol_rules());
    let target = NetLocation::from_str("198.18.0.1:53", None).unwrap();
    let (_peer, inbound) = tokio::io::duplex(1024);
    let mut inbound = PeekMessageStream::new(crate::vless::VlessMessageStream::new(inbound));
    let started = tokio::time::Instant::now();
    let setup = setup_fixed_fixture(
        &mut inbound,
        &selector,
        &resolver,
        target.clone(),
        fixed::EarlyAction::Flush,
    )
    .await;
    assert!(!setup.initial_flush_done);
    check_immediate(setup, started, target).await;
}
async fn check_immediate(
    setup: fixed::FixedSetup,
    started: tokio::time::Instant,
    target: NetLocation,
) {
    let mut setup = setup.outbound;
    assert_eq!(tokio::time::Instant::now(), started);
    assert_eq!(setup.reply_identity, target);
    let response = exchange(&mut setup.stream, &query(RecordType::A)).await;
    assert_eq!(response.metadata.id, 42);
    assert_eq!(response.answers.len(), 1);
}

fn forwarding_selector(
    real: &Arc<dyn Resolver>,
    context: &Arc<DnsContext>,
    name: &str,
    destination: Option<NetLocation>,
) -> ClientProxySelector {
    let resources = crate::resources::test_support::new_scope(Default::default());
    ClientProxySelector::new(vec![ConnectRule::new(
        vec![NetLocationMask::from(name).unwrap()],
        ConnectAction::new_allow(
            destination,
            crate::tcp::chain_builder::build_direct_chain_group(real.clone(), &resources),
        ),
    )])
    .with_fake_dns_context(Some(context.clone()))
    .unwrap()
}
#[tokio::test]
async fn legacy_replies_preserve_domain_encoded_fake_ips_without_resolution() {
    let real: Arc<dyn Resolver> = Arc::new(RealDns);
    let context = Arc::new(DnsContext::new(Default::default(), real.clone()).unwrap());
    let selector = forwarding_selector(&real, &context, "encoded.example", None);
    let fake = context.allocate("encoded.example", false).unwrap();
    for text in [fake.to_string(), format!("::ffff:{fake}")] {
        for port in [53, 443] {
            check_encoded(&selector, &real, &text, port).await;
        }
    }
}
async fn check_encoded(
    selector: &ClientProxySelector,
    real: &Arc<dyn Resolver>,
    text: &str,
    port: u16,
) {
    let wire = NetLocation::new(crate::address::Address::Hostname(text.to_owned()), port);
    let expected = NetLocation::from_ip_addr(text.parse().unwrap(), port);
    let route = route_prepared_udp(selector, selector.prepare(wire.into()).unwrap(), real, true)
        .await
        .unwrap();
    check_identity(route, port, expected);
}
fn check_identity(route: UdpRoute<'_>, port: u16, expected: NetLocation) {
    match route {
        UdpRoute::Local(setup) => {
            assert_eq!(port, 53);
            assert_eq!(setup.reply_identity, expected);
        }
        UdpRoute::Forward {
            target,
            reply_identity,
            ..
        } => {
            assert_eq!(port, 443);
            assert_eq!(reply_identity, expected);
            assert_eq!(target.address().hostname(), Some("encoded.example"));
            assert!(target.resolved_addr().is_none());
        }
    }
}

fn single_entry(real: &Arc<dyn Resolver>) -> Arc<DnsContext> {
    Arc::new(
        DnsContext::new(
            FakeIpOptions {
                max_entries: 1,
                ..Default::default()
            },
            real.clone(),
        )
        .unwrap(),
    )
}
#[tokio::test]
async fn restored_target_is_frozen_and_override_to_53_does_not_reintercept() {
    let real: Arc<dyn Resolver> = Arc::new(RealDns);
    let context = single_entry(&real);
    let override_address = NetLocation::from_str("127.0.0.1:53", None).unwrap();
    let selector = forwarding_selector(
        &real,
        &context,
        "first.example",
        Some(override_address.clone()),
    );
    let fake = context.allocate("first.example", false).unwrap();
    let wire = NetLocation::from_ip_addr(fake, 443);
    let prepared = selector.prepare(wire.clone().into()).unwrap();
    context.allocate("second.example", false).unwrap();
    let route = route_prepared_udp(&selector, prepared, &real, false)
        .await
        .unwrap();
    check_override(route, &override_address, &wire);
    assert_evicted(&selector, wire);
}
fn assert_evicted(selector: &ClientProxySelector, wire: NetLocation) {
    assert_eq!(
        selector.prepare(wire.into()).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
}
fn check_override(route: UdpRoute<'_>, override_address: &NetLocation, wire: &NetLocation) {
    let UdpRoute::Forward {
        target,
        reply_identity,
        ..
    } = route
    else {
        panic!("override must not dispatch locally")
    };
    assert_eq!(target.location(), override_address);
    assert_eq!(&reply_identity, wire);
}
