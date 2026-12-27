use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use std::num::NonZeroU32;

fn plan() -> LinuxWireguardInterfacePlan {
    let source = json!({"protected_table":176,"interfaces":[{"role":"client","initial_state":"up_keyless","device_name":"test-wg","device_alias":"test-link","backend":"require_native","private_key":STANDARD.encode([1;32]),"listen_port":51820,"mtu":1408,"addresses":["10.77.0.2/32"],"routes":["198.51.100.0/24"],"underlay_device":"veth0","underlay_routes":[{"prefix":"192.0.2.0/24"}],"underlay_mark":16994,"underlay_table":177,"peers":[{"public_key":STANDARD.encode([2;32]),"endpoint":"192.0.2.2:51820","allowed_ips":["198.51.100.0/24"]}]}]});
    crate::config::linux_wireguard::compile(
        serde_json::from_value(source).unwrap(),
        Default::default(),
    )
    .unwrap()
    .interfaces
    .remove(0)
}
fn up_record(plan: &LinuxWireguardInterfacePlan) -> Record {
    Record {
        version: 2,
        boot: "test-boot".into(),
        namespace: "test-namespace".into(),
        interface: Identity {
            index: NonZeroU32::new(1).unwrap(),
            name: plan.scope.device_name.clone(),
            alias: plan.scope.device_alias.clone(),
            protocol: Protocol::Wireguard,
        },
        local_fingerprint: fingerprint(&plan.public_key.0),
        peer_fingerprint: peer_set_fingerprint(plan).unwrap(),
        listen_port: plan.scope.listen_port,
        mark: plan.scope.underlay_mark,
        up_preset_fingerprint: Some(preset_fingerprint(plan).unwrap()),
        socket_probe: None,
    }
}
fn keyless_snapshot(record: &Record) -> DeviceSnapshot {
    DeviceSnapshot {
        index: record.interface.index,
        name: record.interface.name.as_bytes().to_vec(),
        has_private_key: false,
        public_key: None,
        listen_port: record.listen_port,
        fwmark: record.mark,
        peers: Vec::new(),
    }
}
#[test]
fn up_recovery_requires_owned_identity_and_exact_port_and_mark() {
    let plan = plan();
    let record = up_record(&plan);
    let mut state = keyless_snapshot(&record);
    assert!(recoverable_up(&record, &state, &plan));
    state.has_private_key = true;
    state.public_key = Some(plan.public_key.0);
    assert!(recoverable_up(&record, &state, &plan));
    state.public_key = Some([4; 32]);
    assert!(!recoverable_up(&record, &state, &plan));
    state.public_key = Some(plan.public_key.0);
    state.listen_port = 0;
    assert!(!recoverable_up(&record, &state, &plan));
    state.listen_port = record.listen_port;
    state.fwmark = 0;
    assert!(!recoverable_up(&record, &state, &plan));
}
#[test]
fn down_journal_has_no_up_preset_or_socket_probe() {
    let mut record = up_record(&plan());
    record.version = 1;
    record.up_preset_fingerprint = None;
    let serialized = serde_json::to_value(record).unwrap();
    assert!(serialized.get("up_preset_fingerprint").is_none());
    assert!(serialized.get("socket_probe").is_none());
    let restored: Record = serde_json::from_value(serialized).unwrap();
    assert!(restored.up_preset_fingerprint.is_none());
    assert!(restored.socket_probe.is_none());
}
#[test]
fn no_record_cleanup_rechecks_preset_after_profile_drift() {
    let mut plan = plan();
    let record = up_record(&plan);
    let mut state = keyless_snapshot(&record);
    assert!(matches_initial_state(&plan, true, &state));
    state.has_private_key = true;
    state.public_key = Some([4; 32]);
    assert!(!matches_initial_state(&plan, true, &state));
    plan.scope.initial_state = InitialState::DownEmpty;
    state.has_private_key = false;
    state.public_key = None;
    state.listen_port = 0;
    state.fwmark = 0;
    assert!(matches_initial_state(&plan, false, &state));
    assert!(!matches_initial_state(&plan, true, &state));
}
