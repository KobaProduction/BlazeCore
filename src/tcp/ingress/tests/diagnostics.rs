use super::*;
use crate::control::flows::FlowRegistry;
use crate::traffic::diagnostics::{Data, Feed};

fn watch(registry: &FlowRegistry, detailed: bool) -> Feed {
    watch_at(registry, log::LevelFilter::Debug, detailed)
}

fn watch_at(registry: &FlowRegistry, level: log::LevelFilter, detailed: bool) -> Feed {
    let traffic = Arc::new(crate::traffic::Registry::default());
    registry.traffic.set(traffic.clone()).unwrap();
    traffic
        .diagnostics
        .subscribe(level, Default::default(), None, detailed)
}

#[tokio::test]
async fn tcp_udp_report_setup_failures_once() {
    for udp in [false, true] {
        for (mode, phase, kind) in [
            ("blocked", "routing", "PermissionDenied"),
            ("dns_failed", "routing", "NotFound"),
            ("dial_failed", "dial", "ConnectionRefused"),
        ] {
            let (selector, resolver, registry) = notes_fixture(mode);
            let mut feed = watch(&registry, true);
            let result = notes::connect(udp, mode, &selector, &resolver, &registry).await;
            assert_eq!(result.is_err(), udp || mode != "blocked");
            assert_failure(&mut feed, if udp { "udp" } else { "tcp" }, phase, kind);
        }
    }
}

fn assert_failure(feed: &mut Feed, expected: &str, at: &str, kind: &str) {
    let event = feed.rx.try_recv().unwrap();
    assert_eq!(event.context.generation, Some(11));
    assert!(feed.rx.try_recv().is_err());
    assert_failure_data(&event.data, expected, at, kind);
}

fn assert_failure_data(data: &Data, expected: &str, at: &str, kind: &str) {
    let Data::DialFailed {
        network,
        phase,
        error_kind,
        chain,
        destination,
        ..
    } = data
    else {
        panic!("expected failed setup, got {data:?}")
    };
    assert_eq!(*network, expected);
    assert_eq!(*phase, at);
    assert_eq!(error_kind, kind);
    if at == "dial" {
        assert_eq!(chain, &["DIRECT"]);
    }
    assert_eq!(destination.as_ref().unwrap().host, "fixture.test");
}

#[tokio::test]
async fn tcp_setup_includes_ready_and_retains_attempt_start() {
    let (selector, resolver, registry) = notes_fixture("success");
    let mut feed = watch(&registry, false);
    let target = NetLocation::from_str("fixture.test:443", None).unwrap();
    let prepared = PreparedTcp::new(&selector, target, vec![]).unwrap();
    let before_dial = std::time::Instant::now();
    let result = prepared
        .connect(&mut tokio::io::empty(), &selector, &resolver)
        .await
        .unwrap();
    let setup = result.setup.unwrap();
    let id = setup.client_stream.flow().unwrap().id.replace('-', "");
    let route = feed.rx.try_recv().unwrap();
    assert_eq!(route.context.trace_id, id);
    assert!(route.context.start <= before_dial);
    let timings = feed.rx.try_recv().unwrap();
    let Data::SetupTimings { phases } = &timings.data else {
        panic!("missing timings")
    };
    assert!(phases.iter().any(|time| time.phase == Phase::Setup));
    assert_eq!(timings.context.trace_id, id);
}

#[tokio::test(start_paused = true)]
async fn dropped_dial_reports_deadline_without_destination() {
    let (selector, resolver, registry) = notes_fixture("aborted");
    let mut feed = watch(&registry, false);
    let service = IngressCapability::from(Arc::new(selector)).bind(resolver);
    let stream = Box::new(tokio::io::duplex(128).0);
    let result = raw::setup(&service, stream, request()).await;
    assert!(matches!(result,Err(error) if error.kind()==io::ErrorKind::TimedOut));
    let event = feed.rx.try_recv().unwrap();
    assert!(
        matches!(&event.data,Data::DialFailed {phase:"dial",error_kind,destination:None,..} if error_kind=="TimedOut")
    );
    assert!(feed.rx.try_recv().is_err());
}

fn all_block(registry: &Arc<FlowRegistry>) -> crate::config::ResolvedRuleConfig {
    use crate::control::{catalog::RuleDescription, flows::FlowContext};
    let mut rule = crate::config::ResolvedRuleConfig {
        action: crate::config::ResolvedRuleActionConfig::Block,
        ..Default::default()
    };
    rule.criteria.description = Some(Arc::new(RuleDescription {
        payload: "all".into(),
        proxy: "REJECT".into(),
        context: Some(Arc::new(FlowContext {
            registry: registry.clone(),
            generation: 11,
            inbound: "test".into(),
            scope: "root".into(),
            protocol: "fixture".into(),
        })),
    }));
    rule
}

#[tokio::test]
async fn block_only_selector_retains_inbound_context_without_a_chain() {
    use crate::tcp::tcp_client_handler_factory::create_test_selector;
    let resources = crate::resources::test_support::new_scope(Default::default());
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let registry = Arc::new(FlowRegistry::default());
    let mut feed = watch(&registry, true);
    let selector =
        create_test_selector(vec![all_block(&registry)], resolver.clone(), &resources).unwrap();
    for udp in [false, true] {
        let result = notes::connect(udp, "blocked", &selector, &resolver, &registry).await;
        assert_eq!(result.is_err(), udp);
        assert_failure(
            &mut feed,
            if udp { "udp" } else { "tcp" },
            "routing",
            "PermissionDenied",
        );
    }
}

#[tokio::test]
async fn rejected_bittorrent_reports_transport_specific_protocols() {
    let registry = Arc::new(FlowRegistry::default());
    let mut feed = watch(&registry, false);
    let selector = blocking_selector(&registry);
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let prefix = b"\x13BitTorrent protocol".to_vec();
    let prepared = PreparedTcp::new(&selector, request().target, prefix).unwrap();
    let setup = prepared
        .connect(&mut tokio::io::empty(), &selector, &resolver)
        .await
        .unwrap();
    assert!(setup.setup.is_none());
    assert_detected(&mut feed, "bittorrent");
    check_utp_block(&selector, &resolver).await;
    assert_detected(&mut feed, "utp");
}

#[tokio::test]
async fn late_inspection_updates_the_protocol_without_resetting_the_failure_phase() {
    let registry = Arc::new(FlowRegistry::default());
    let mut feed = watch(&registry, false);
    let description = all_block(&registry).criteria.description.unwrap();
    let flow = description.context.as_ref().unwrap();
    let attempt = crate::control::flows::attempt::Attempt::start(flow, "tcp", &request().target);
    attempt.routing(None);
    attempt.phase("inspect");
    attempt.detected(Some(crate::rules::Protocol::BitTorrent));
    attempt.fail(io::ErrorKind::BrokenPipe);
    let event = feed.rx.try_recv().unwrap();
    assert!(matches!(
        &event.data,
        Data::DialFailed {
            phase: "inspect",
            detected_protocol: Some("bittorrent"),
            ..
        }
    ));
}

fn blocking_selector(registry: &Arc<FlowRegistry>) -> ClientProxySelector {
    use crate::rules::{Compiler, Expression, Protocol};
    let description = all_block(registry).criteria.description.unwrap();
    let predicate = Compiler::default()
        .compile(Expression::Protocol(vec![Protocol::BitTorrent]))
        .unwrap();
    ClientProxySelector::new(vec![
        ConnectRule::compiled(predicate, false, ConnectAction::Block),
        ConnectRule::new(
            vec![NetLocationMask::ANY],
            failed_action(io::ErrorKind::ConnectionRefused),
        ),
    ])
    .with_flow_context(description.context.clone())
}

async fn check_utp_block(selector: &ClientProxySelector, resolver: &Arc<dyn Resolver>) {
    use crate::routing::ingress::{DatagramCapability, is_policy_block};
    let mut syn = [0; 20];
    syn[0] = 0x41;
    let result = DatagramCapability::new(selector, resolver)
        .connect_packet(request().target, None, &syn)
        .await;
    assert!(matches!(result,Err(error) if is_policy_block(&error)));
}

fn assert_detected(feed: &mut Feed, label: &str) {
    let event = feed.rx.try_recv().unwrap();
    let Data::DialFailed {
        detected_protocol,
        phase,
        destination,
        ..
    } = &event.data
    else {
        panic!("missing rejection for {label}");
    };
    assert_eq!(*detected_protocol, Some(label));
    assert_eq!(*phase, "routing");
    assert!(destination.is_none());
    assert!(feed.rx.try_recv().is_err());
}

fn prelude() -> (IngressService, Feed) {
    let (selector, resolver, registry) = notes_fixture("success");
    let feed = watch(&registry, false);
    (
        IngressCapability::from(Arc::new(selector)).bind(resolver),
        feed,
    )
}

fn assert_prelude_error(mut feed: Feed, expected: &str) {
    let route = feed.rx.try_recv().unwrap();
    assert!(matches!(route.data, Data::RouteSelected { .. }));
    let timings = feed.rx.try_recv().unwrap();
    assert!(matches!(timings.data, Data::SetupTimings { .. }));
    let error = feed.rx.try_recv().unwrap();
    assert_eq!(error.context.trace_id, route.context.trace_id);
    assert!(
        matches!(&error.data,Data::DialFailed {phase, error_kind,destination:None,..}
        if *phase == expected && error_kind == "BrokenPipe")
    );
    assert_setup_close(&mut feed, &route.context.trace_id);
}

fn assert_setup_close(feed: &mut Feed, trace: &str) {
    let closed = feed.rx.try_recv().unwrap();
    assert_eq!(closed.context.trace_id, trace);
    assert!(matches!(
        closed.data,
        Data::FlowClosed {
            close_reason: "setup_failed",
            cancelled: false,
            ..
        }
    ));
    assert!(feed.rx.try_recv().is_err());
}

#[tokio::test]
async fn warning_only_receives_raw_initial_data_failure_without_an_info_span() {
    let (selector, resolver, registry) = notes_fixture("success");
    let mut feed = watch_at(&registry, log::LevelFilter::Warn, false);
    let service = IngressCapability::from(Arc::new(selector)).bind(resolver);
    let mut setup = request();
    setup.prefix = vec![1];
    let stream = Box::new(tokio::io::duplex(128).0);
    assert!(raw::setup(&service, stream, setup).await.is_err());
    let event = feed.rx.try_recv().unwrap();
    assert!(matches!(
        &event.data,
        Data::DialFailed {
            phase: "initial_data",
            ..
        }
    ));
    assert!(feed.rx.try_recv().is_err());
}

#[tokio::test]
async fn raw_failed_final_reply_is_reported_before_close() {
    let (service, feed) = prelude();
    let mut setup = request();
    setup.success = Some(vec![1].into_boxed_slice());
    let stream = Box::new(tokio::io::duplex(128).0);
    assert!(raw::setup(&service, stream, setup).await.is_err());
    assert_prelude_error(feed, "final_ack");
}

#[tokio::test]
async fn tuic_failed_initial_write_is_reported_before_close() {
    let (service, feed) = prelude();
    let stream = Box::new(tokio::io::duplex(128).0);
    let result = native_quic::setup(
        service,
        stream,
        &request().target,
        vec![1],
        native_quic::Reply::Tuic,
    )
    .await;
    assert!(result.is_err());
    assert_prelude_error(feed, "initial_data");
}

#[tokio::test]
async fn implicit_failed_initial_write_is_reported_before_close() {
    let (service, feed) = prelude();
    let mut stream = tokio::io::duplex(128).0;
    let result = implicit::setup(
        &mut stream,
        service,
        |s| s.prepare(request().target, vec![1]),
        |_| {},
    )
    .await;
    assert!(result.is_err());
    assert_prelude_error(feed, "initial_data");
}

fn request() -> raw::Request {
    raw::Request {
        target: NetLocation::from_str("fixture.test:443", None).unwrap(),
        source: None,
        prefix: vec![],
        success: None,
        failure: None,
        need_flush: false,
        timeout: std::time::Duration::from_secs(2),
    }
}
