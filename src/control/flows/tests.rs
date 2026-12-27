use super::super::connection_notes::Phase;
use super::*;
fn context(
    registry: &Arc<FlowRegistry>,
    generation: u64,
    inbound: &str,
    scope: &str,
    protocol: &str,
) -> FlowContext {
    FlowContext {
        registry: registry.clone(),
        generation,
        inbound: inbound.into(),
        scope: scope.into(),
        protocol: protocol.into(),
    }
}
fn addr(target: &str) -> ResolvedLocation {
    NetLocation::from_str(target, None).unwrap().into()
}
#[test]
fn connection_notes_are_optional_and_disappear_with_active_connections() {
    for enabled in [false, true] {
        let registry = Arc::new(FlowRegistry::new(enabled));
        let context = context(&registry, 7, "test", "root", "Socks5");
        let notes = registry.start_notes();
        let weak = notes.as_ref().map(Arc::downgrade);
        if let Some(notes) = &notes {
            notes.event(Phase::Routing, format_args!("fixture rule"));
        }
        assert!(registry.snapshot(0).connections.is_empty());
        let guard = noted(&context, notes, vec!["DIRECT".into()]);
        check_notes(&registry, &guard, enabled);
        registry.cancel(&guard.entry.id);
        assert!(guard.entry.cancel.is_cancelled());
        drop(guard);
        assert!(weak.is_none_or(|notes| notes.upgrade().is_none()));
        let snapshot = registry.snapshot(0);
        assert!(snapshot.connections.is_empty());
        assert_eq!((snapshot.upload_total, snapshot.download_total), (13, 27));
    }
}
fn noted(
    context: &FlowContext,
    notes: Option<Arc<ConnectionNotes>>,
    chains: Vec<String>,
) -> FlowGuard {
    let info = FlowInfo {
        notes,
        ..Default::default()
    };
    context.register("tcp", &addr("fixture.test:443"), chains, "all", info)
}
fn check_notes(registry: &FlowRegistry, guard: &FlowGuard, enabled: bool) {
    guard.entry.counters.upload(13);
    guard.entry.counters.download(27);
    let snapshot = serde_json::to_value(registry.snapshot(0)).unwrap();
    let connection = &snapshot["connections"][0];
    assert_eq!(connection["id"], guard.entry.id);
    assert_eq!(connection["blazecoreGeneration"], 7);
    assert_eq!(connection["chains"], serde_json::json!(["DIRECT"]));
    assert_eq!(connection.get("notes").is_some(), enabled);
    if enabled {
        assert_eq!(connection["notes"][0]["text"], "fixture rule");
        assert!(connection["notes"][0]["elapsedUs"].is_u64());
    }
}
#[test]
fn connection_notes_allow_concurrent_snapshots_and_close() {
    let registry = Arc::new(FlowRegistry::new(true));
    let context = context(&registry, 1, "test", "root", "fixture");
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for _ in 0..1000 {
                registry.snapshot(0);
            }
        });
        for _ in 0..1000 {
            let notes = registry.start_notes().unwrap();
            let guard = noted(&context, Some(notes.clone()), vec![]);
            notes.event(Phase::Setup, format_args!("outbound ready"));
            drop(guard);
        }
    });
    assert!(registry.snapshot(0).connections.is_empty());
}
#[test]
fn sniffed_udp_protocol_is_separate_from_inbound_proxy_type() {
    let registry = Arc::new(FlowRegistry::default());
    let context = context(&registry, 1, "local", "default", "Socks5");
    for protocol in [
        None,
        Some(crate::rules::Protocol::Stun),
        Some(crate::rules::Protocol::Dtls),
    ] {
        let info = FlowInfo {
            sniff_protocol: protocol,
            ..Default::default()
        };
        let guard = context.register(
            "udp",
            &addr("192.0.2.1:443"),
            vec!["DIRECT".into()],
            "calls",
            info,
        );
        check_protocol(&guard, protocol);
    }
}
fn check_protocol(guard: &FlowGuard, protocol: Option<crate::rules::Protocol>) {
    let metadata = serde_json::to_value(&guard.entry.metadata).unwrap();
    assert_eq!(metadata["network"], "udp");
    assert_eq!(metadata["type"], "Socks5");
    assert_eq!(
        metadata["sniffProtocol"],
        protocol.map_or("", |p| p.as_str())
    );
}
#[test]
fn metadata_keeps_wire_restored_sniffed_and_effective_targets_separate() {
    let registry = Arc::new(FlowRegistry::default());
    let context = context(&registry, 1, "local", "tls/default", "Socks5");
    let guard = override_target(&context);
    let metadata = &guard.entry.metadata;
    assert_eq!(metadata.source_ip, "192.0.2.1");
    assert_eq!(metadata.source_port, "1234");
    assert_eq!(metadata.blazecore_original_destination, "198.18.0.1:443");
    assert_eq!(metadata.host, "restored.example");
    assert_eq!(metadata.sniff_host, "sniffed.example");
    assert_eq!(metadata.remote_destination, "override.example:8443");
    assert_eq!(metadata.dns_mode, "fake-ip");
}
fn override_target(context: &FlowContext) -> FlowGuard {
    let target = addr("override.example:8443");
    context.register(
        "tcp",
        &target,
        vec!["exit".into(), "outbound".into()],
        "match all",
        FlowInfo {
            source: Some("192.0.2.1:1234".parse().unwrap()),
            original: Some(NetLocation::from_str("198.18.0.1:443", None).unwrap()),
            restored_host: Some("restored.example".into()),
            sniff_host: Some("sniffed.example".into()),
            fake_dns: true,
            ..Default::default()
        },
    )
}
fn udp(registry: &Arc<FlowRegistry>, generation: u64) -> FlowGuard {
    let context = context(registry, generation, "test", "root", "Socks5");
    context.register(
        "udp",
        &addr("fixture.test:443"),
        Vec::new(),
        "all",
        FlowInfo::default(),
    )
}
fn snapshot(registry: &FlowRegistry) -> serde_json::Value {
    serde_json::to_value(registry.snapshot(0)).unwrap()
}
#[test]
fn udp_repeat_totals_include_live_and_closed_generations() {
    let registry = Arc::new(FlowRegistry::default());
    let ordinary = udp(&registry, 1);
    check_ordinary(&registry, &ordinary);
    check_old(&registry);
    let new = udp(&registry, 2);
    new.entry.counters.upload(21);
    new.entry.counters.record_udp_repeat(7);
    new.entry.counters.record_udp_repeat(7);
    let live = snapshot(&registry);
    check_live(&live, &new);
    drop(new);
    drop(ordinary);
    let closed = snapshot(&registry);
    assert_eq!(closed["connections"], serde_json::json!([]));
    assert_eq!(closed["uploadTotal"], 39);
    assert_eq!(closed["blazecoreUdpRepeats"], live["blazecoreUdpRepeats"]);
}
fn check_ordinary(registry: &FlowRegistry, ordinary: &FlowGuard) {
    assert!(snapshot(registry).get("blazecoreUdpRepeats").is_none());
    assert!(
        snapshot(registry)["connections"][0]
            .get("blazecoreUdpRepeats")
            .is_none()
    );
    assert!(ordinary.entry.counters.udp_repeats.get().is_none());
}
fn check_old(registry: &Arc<FlowRegistry>) {
    let old = udp(registry, 1);
    old.entry.counters.upload(18);
    old.entry.counters.record_udp_repeat(9);
    let first = snapshot(registry);
    assert_eq!(
        first["blazecoreUdpRepeats"],
        serde_json::json!({"datagrams":1,"payloadBytes":9})
    );
    drop(old);
}
fn check_live(snapshot: &serde_json::Value, new: &FlowGuard) {
    assert_eq!(snapshot["uploadTotal"], 39);
    assert_eq!(
        snapshot["blazecoreUdpRepeats"],
        serde_json::json!({"datagrams":3,"payloadBytes":23})
    );
    let connections = snapshot["connections"].as_array().unwrap();
    assert_eq!(connections.len(), 2);
    let current = connections
        .iter()
        .find(|row| row["id"] == new.entry.id)
        .unwrap();
    assert_eq!(current["upload"], 21);
    assert_eq!(
        current["blazecoreUdpRepeats"],
        serde_json::json!({"datagrams":2,"payloadBytes":14})
    );
}
const FIELD: &str = "blazecoreAntiDpiRejects";
#[test]
fn anti_dpi_rejection_totals_are_optional_and_belong_to_the_registry() {
    let guard = test_guard();
    let registry = Arc::clone(&guard.registry);
    let snapshot = || serde_json::to_value(registry.snapshot(0)).unwrap();
    assert!(snapshot().get(FIELD).is_none());

    registry.record_anti_dpi_udp_reject();
    assert_eq!(
        snapshot()[FIELD],
        serde_json::json!({"tcpFlows": 0, "udpDestinations": 1})
    );
    let live = unmatched(&registry);
    assert!(live["connections"][0].get(FIELD).is_none());
    drop(guard);
    check_closed(&registry);
    let fresh = serde_json::to_value(FlowRegistry::default().snapshot(0)).unwrap();
    assert!(fresh.get(FIELD).is_none());
}
fn unmatched(registry: &FlowRegistry) -> serde_json::Value {
    registry.record_anti_dpi_tcp_reject(TcpRejectReason::Unmatched);
    let live = snapshot(registry);
    assert_eq!(
        live[FIELD],
        serde_json::json!({
            "tcpFlows": 1, "udpDestinations": 1,
            "tcpReasons": {"explicitTls": 0, "explicitHttp": 0, "unmatched": 1},
        })
    );
    live
}
fn check_closed(registry: &FlowRegistry) {
    registry.record_anti_dpi_udp_reject();
    for reason in [
        TcpRejectReason::Explicit(TcpProtocol::Tls),
        TcpRejectReason::Explicit(TcpProtocol::Http),
        TcpRejectReason::Unmatched,
    ] {
        registry.record_anti_dpi_tcp_reject(reason);
    }
    let closed = snapshot(registry);
    assert_eq!(closed["connections"], serde_json::json!([]));
    assert_eq!(
        closed[FIELD],
        serde_json::json!({
            "tcpFlows": 4, "udpDestinations": 2,
            "tcpReasons": {"explicitTls": 1, "explicitHttp": 1, "unmatched": 2},
        })
    );
}
#[test]
fn retired_outbound_cancellation_preserves_other_paths_and_new_connections() {
    check_retired_outbounds(Arc::new(FlowRegistry::managed(false)));
}

#[test]
fn embedded_configuration_retires_old_paths_without_closing_on_selection() {
    let registry = Arc::new(FlowRegistry::live_configuration(false));
    assert!(!registry.close_on_selection);
    check_retired_outbounds(registry);
}

fn check_retired_outbounds(registry: Arc<FlowRegistry>) {
    let flow = |generation, name: &str| {
        let context = context(&registry, generation, "entry", "root", "Socks5");
        let target = addr("test.example:443");
        context.register(
            "tcp",
            &target,
            vec![name.into(), "outer".into()],
            "all",
            FlowInfo::default(),
        )
    };
    let old = flow(1, "east");
    let other = flow(2, "west");
    let new = flow(3, "east");
    registry.cancel_retired_outbounds(3, &["east"].into());
    assert!(old.entry.cancel.is_cancelled());
    assert!(!other.entry.cancel.is_cancelled());
    assert!(!new.entry.cancel.is_cancelled());
}

#[test]
fn close_transfers_totals_and_cancel_all_does_not_block_new_flows() {
    let guard = test_guard();
    let registry = guard.registry.clone();
    guard.entry.counters.upload(13);
    guard.entry.counters.download(27);
    registry.cancel_all();
    assert!(guard.entry.cancel.is_cancelled());
    let snapshot = registry.snapshot(0);
    assert_eq!((snapshot.upload_total, snapshot.download_total), (13, 27));
    assert_eq!(snapshot.connections.len(), 1);
    drop(guard);
    let snapshot = registry.snapshot(0);
    assert_eq!((snapshot.upload_total, snapshot.download_total), (13, 27));
    assert!(snapshot.connections.is_empty());
    assert_new_flow(&registry);
}

fn assert_new_flow(registry: &Arc<FlowRegistry>) {
    let context = context(registry, 2, "new", "root", "Socks5");
    let new = context.register(
        "udp",
        &addr("test.example:443"),
        Vec::new(),
        "all",
        FlowInfo::default(),
    );
    assert!(!new.entry.cancel.is_cancelled());
}
