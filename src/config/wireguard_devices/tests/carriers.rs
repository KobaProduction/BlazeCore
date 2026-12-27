use super::*;
use crate::config::{ResolvedClientChain as ClientChain, composition::pool_choice};
use crate::option_util::OneOrSome;

fn carrier_choices(mtu: u16) -> (ClientChain, ClientChain) {
    let mut carrier = client();
    carrier["protocol"]["mtu"] = json!(mtu);
    let single: ClientChain = crate::config::test_support::from_json(json!([carrier])).unwrap();
    let multiple: ClientChain = crate::config::test_support::from_json(json!([
        carrier,
        {"address":"192.0.2.1:1080", "protocol":{"type":"socks"}}
    ]))
    .unwrap();
    (single, multiple)
}

fn pool(members: Vec<ClientChain>) -> ClientChain {
    ClientChain {
        hops: OneOrSome::One(pool_choice(members)),
    }
}

#[test]
fn carrier_mtu_checks_single_hop_choice_members() {
    for mtu in [1359, 1360] {
        let (single, multiple) = carrier_choices(mtu);
        let choice = pool(vec![multiple.clone(), single]);
        let result = validate_carrier_chain_mtu(&choice, 1280);
        if mtu < 1360 {
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(
                error.to_string(),
                "WireGuard peer_client_chain requires carrier MTU >= 1360"
            );
        } else {
            result.unwrap();
        }
        validate_carrier_chain_mtu(&pool(vec![multiple]), 1280).unwrap();
    }
}

#[cfg(feature = "wireguard")]
const INNER_MTU: u16 = 1281;

#[cfg(feature = "wireguard")]
fn inner_client(endpoint: &str, profile: Option<Value>) -> Value {
    let mut inner = client();
    inner["address"] = json!(endpoint);
    inner["protocol"]["mtu"] = json!(INNER_MTU);
    inner["protocol"]["peer_client_chain"] = json!("carrier");
    if let Some(profile) = profile {
        inner["protocol"]["amnezia"] = profile;
    }
    inner
}

#[cfg(feature = "wireguard")]
fn compile(inner: &Value, mtu: u16) -> io::Result<ValidatedConfigs> {
    let mut carrier = client();
    carrier["address"] = json!("192.0.2.2:51821");
    carrier["protocol"]["mtu"] = json!(mtu);
    validate(json!([
        {"client_group": "carrier", "client_chains": [carrier]},
        {"address": "127.0.0.1:1080", "protocol": {"type": "socks"},
         "rules": [{"masks": "0.0.0.0/0", "action": "allow",
                    "client_chain": [inner]}]}
    ]))
}

#[cfg(feature = "wireguard")]
fn check_required(case: &str, inner: &Value, required: u16) {
    let accepted = compile(inner, required)
        .unwrap_or_else(|error| panic!("{case}: carrier MTU {required} failed: {error}"));
    let mut mtus: Vec<_> = accepted
        .wireguard_endpoints
        .iter()
        .map(|device| device.mtu)
        .collect();
    mtus.sort_unstable();
    assert_eq!(mtus, [INNER_MTU, required], "{case}");
}

#[cfg(feature = "wireguard")]
fn check_below(case: &str, inner: &Value, required: u16, protocol: &str) {
    let below = required - 1;
    let error = compile(inner, below)
        .err()
        .unwrap_or_else(|| panic!("{case}: carrier MTU {below} unexpectedly compiled"));
    assert_eq!(
        error.kind(),
        io::ErrorKind::InvalidInput,
        "{case}: MTU {below}"
    );
    assert_eq!(
        error.to_string(),
        format!("{protocol} peer_client_chain requires carrier MTU >= {required}"),
        "{case}"
    );
}

#[cfg(feature = "wireguard")]
fn check_mtu(case: &str, endpoint: &str, profile: Option<Value>, required: u16) {
    let protocol = if profile.is_some() {
        "AmneziaWG"
    } else {
        "WireGuard"
    };
    let inner = inner_client(endpoint, profile);
    check_required(case, &inner, required);
    check_below(case, &inner, required, protocol);
}

#[cfg(all(feature = "wireguard", feature = "amneziawg"))]
fn data_cases() {
    let data_profile = json!({"version": "3.1", "s4": 37});
    for (case, endpoint, required) in [
        ("Amnezia IPv4 data", "192.0.2.1:51820", 1378),
        ("Amnezia IPv6 data", "[2001:db8::1]:51820", 1398),
        ("Amnezia hostname data", "vpn.example:51820", 1398),
    ] {
        check_mtu(case, endpoint, Some(data_profile.clone()), required);
    }
}

#[cfg(all(feature = "wireguard", feature = "amneziawg"))]
fn control_cases() {
    let v6 = "[2001:db8::1]:51820";
    for (case, options, required) in [
        (
            "Amnezia handshake initiation",
            json!({"version":"3.1","s1":1210}),
            1406,
        ),
        (
            "Amnezia CPS initiation datagram",
            json!({"version":"3.1","i1":"<r 1362>"}),
            1410,
        ),
        (
            "Amnezia ranged junk",
            json!({"version":"3.1","jc":1,"jmin":1340,"jmax":1361}),
            1408,
        ),
    ] {
        check_mtu(case, v6, Some(options), required);
    }
}

#[cfg(all(feature = "wireguard", feature = "amneziawg"))]
fn check_cookie_sizes() {
    let v6 = "[2001:db8::1]:51820";
    for (case, options, required) in [
        (
            "Amnezia cookie enabled",
            json!({"version":"3.1","s3":1294}),
            1406,
        ),
        (
            "Amnezia cookie disabled",
            json!({"version":"3.1","s3":1294,"disable_cookies":true}),
            1361,
        ),
    ] {
        check_mtu(case, v6, Some(options), required);
    }
}

#[cfg(feature = "wireguard")]
#[test]
fn carrier_mtu_checks_configured_wireguard_and_amnezia_packet_sizes() {
    check_mtu("plain IPv4", "192.0.2.1:51820", None, 1376);
    #[cfg(feature = "amneziawg")]
    {
        data_cases();
        check_cookie_sizes();
        control_cases();
    }
}
