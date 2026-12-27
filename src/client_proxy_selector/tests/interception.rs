use super::*;
#[test]
fn domain_encoded_ips_restore_without_changing_wire_identity() {
    let context = Arc::new(DnsContext::new(Default::default(), Arc::new(NoDns)).unwrap());
    let selector = ClientProxySelector::new(vec![])
        .with_fake_dns_context(Some(context.clone()))
        .unwrap();
    let ip = context.allocate("encoded.example", false).unwrap();
    for text in [ip.to_string(), format!("::ffff:{ip}")] {
        let wire = NetLocation::new(Address::Hostname(text), 443);
        assert_encoded(&selector, wire);
    }
    invalid(&selector);
    literal(&selector);
    local_dns(&selector, ip);
}
fn assert_encoded(selector: &ClientProxySelector, wire: NetLocation) {
    let target = forward(selector, &wire);
    assert!(target.is_fake_dns());
    assert_eq!(target.destination.wire_destination(), &wire);
    assert_eq!(
        target
            .destination
            .connection_target()
            .endpoint()
            .address()
            .hostname(),
        Some("encoded.example")
    );
}
fn invalid(selector: &ClientProxySelector) {
    assert!(
        selector
            .prepare(NetLocation::new(Address::Hostname("198.18.0.1".into()), 443).into())
            .is_err()
    );
    for port in [53, 443] {
        assert!(
            selector
                .prepare(NetLocation::new(Address::Hostname(String::new()), port).into())
                .is_err()
        );
    }
}
fn literal(selector: &ClientProxySelector) {
    let wire = NetLocation::new(Address::Hostname("192.0.2.1".into()), 443);
    let target = forward(selector, &wire);
    assert_eq!(target.destination.wire_destination(), &wire);
    assert_eq!(
        target
            .destination
            .connection_target()
            .endpoint()
            .to_socket_addr_nonblocking(),
        Some("192.0.2.1:443".parse().unwrap())
    );
}
fn local_dns(selector: &ClientProxySelector, ip: IpAddr) {
    let wire = NetLocation::new(Address::Hostname(ip.to_string()), 53);
    let IngressTarget::LocalDns {
        wire_destination, ..
    } = selector.prepare(wire.clone().into()).unwrap()
    else {
        panic!("not intercepted DNS");
    };
    assert_eq!(wire_destination, wire);
}
#[tokio::test]
async fn preparation_precedes_dns_dispatch_and_nested_rule_gates() {
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    let context = Arc::new(DnsContext::new(Default::default(), resolver.clone()).unwrap());
    let parent = ClientProxySelector::new(vec![allow_rule(vec!["parent.example"])])
        .with_sniff(true)
        .with_fake_dns_context(Some(context.clone()))
        .unwrap();
    let child = ClientProxySelector::new(vec![allow_rule(vec!["0.0.0.0/0"])])
        .inherit_inbound_policy(&parent)
        .unwrap();
    assert!(Arc::ptr_eq(child.fake_dns.as_ref().unwrap(), &context));
    check_sniffing(&parent, &child, &context);
    check_dispatch(&child, &resolver).await;
    reject_override(context);
}
fn check_sniffing(parent: &ClientProxySelector, child: &ClientProxySelector, context: &DnsContext) {
    assert!(parent.should_sniff(&prepared(parent, "203.0.113.7:443")));
    assert!(!child.should_sniff(&prepared(child, "203.0.113.7:443")));
    assert!(!parent.should_sniff(&prepared(parent, "supplied.example:443")));
    let fake = context.allocate("parent.example", false).unwrap();
    let target = format!("{fake}:443");
    assert!(parent.should_sniff(&prepared(parent, &target)));
    assert!(!child.should_sniff(&prepared(child, &target)));
}
async fn check_dispatch(child: &ClientProxySelector, resolver: &Arc<dyn Resolver>) {
    for target in ["198.18.0.9:53", "resolver.invalid:53"] {
        let location = NetLocation::from_str(target, None).unwrap();
        assert!(matches!(
            child.prepare(location.clone().into()).unwrap(),
            IngressTarget::LocalDns { .. }
        ));
        assert_eq!(
            child
                .judge(location.into(), resolver)
                .await
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidInput
        );
    }
}
fn reject_override(context: Arc<DnsContext>) {
    let override_selector = ClientProxySelector::new(vec![allow_rule_with_override(
        vec!["0.0.0.0/0"],
        "198.18.0.9:53",
    )]);
    assert!(
        override_selector
            .with_fake_dns_context(Some(context))
            .is_err()
    );
}
#[test]
fn dns_interception_is_independent_and_inherited_without_reenabling_it() {
    let resolver: Arc<dyn Resolver> = Arc::new(NoDns);
    let context = Arc::new(DnsContext::new(Default::default(), resolver.clone()).unwrap());
    let fake = context.allocate("restored.example", false).unwrap();
    for synthesis in [None, Some(context.clone())] {
        for enabled in [false, true] {
            inherit(&resolver, synthesis.clone(), fake, enabled);
        }
    }
}
fn inherit(
    resolver: &Arc<dyn Resolver>,
    context: Option<Arc<DnsContext>>,
    fake: IpAddr,
    enabled: bool,
) {
    let parent = ClientProxySelector::new(vec![allow_rule(vec!["0.0.0.0/0"])])
        .with_fake_dns_context(context.clone())
        .unwrap()
        .with_dns_interception(resolver.clone(), enabled);
    let child = ClientProxySelector::new(vec![allow_rule(vec!["0.0.0.0/0"])])
        .inherit_inbound_policy(&parent)
        .unwrap();
    for selector in [&parent, &child] {
        check_interception(selector, enabled);
        if context.is_some() {
            check_synthetic(selector, fake, enabled);
        }
    }
    if enabled {
        assert!(!Arc::ptr_eq(
            parent.dns_interception.as_ref().unwrap(),
            child.dns_interception.as_ref().unwrap()
        ));
    }
}
fn check_interception(selector: &ClientProxySelector, enabled: bool) {
    let wire = NetLocation::from_ip_addr("192.0.2.53".parse().unwrap(), 53);
    assert_eq!(
        matches!(
            selector.prepare(wire.clone().into()).unwrap(),
            IngressTarget::LocalDns { .. }
        ),
        enabled
    );
}
fn check_synthetic(selector: &ClientProxySelector, fake: IpAddr, enabled: bool) {
    for port in [53, 443] {
        if port == 53 && enabled {
            continue;
        }
        let IngressTarget::Forward(target) = selector
            .prepare(NetLocation::from_ip_addr(fake, port).into())
            .unwrap()
        else {
            panic!()
        };
        assert!(target.is_fake_dns());
    }
}
