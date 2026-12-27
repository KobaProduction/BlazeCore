use super::*;

fn cases(client: Value, server: Value) -> [(&'static str, Value); 2] {
    [
        (
            "client",
            json!([{
                "address": "127.0.0.1:0",
                "protocol": {"type": "socks"},
                "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": [client]}]
            }]),
        ),
        ("server", json!([server])),
    ]
}

fn check_unprepared(client: &Value, feature: &str, enabled: bool) {
    let resolved_client = crate::config::test_support::from_json(client.clone()).unwrap();
    let resources = crate::resources::test_support::new_scope(Default::default());
    let error = crate::tcp::chain_builder::try_build_client_proxy_chain(
        crate::option_util::OneOrSome::One(ResolvedClientHop::Single(resolved_client)),
        std::sync::Arc::new(crate::resolver::NativeResolver::new()),
        &resources,
    )
    .expect_err("fixture has no prepared connector");
    assert_eq!(
        error.kind(),
        if enabled {
            io::ErrorKind::NotConnected
        } else {
            io::ErrorKind::Unsupported
        },
        "{feature} resolved client: {error}"
    );
}

fn check_provider(entries: Value, role: &str, feature: &str, enabled: bool) {
    let result = validate(entries);
    if enabled {
        let compiled = result.unwrap_or_else(|error| panic!("{feature} {role}: {error}"));
        assert_eq!(compiled.wireguard_endpoints.len(), 1, "{feature} {role}");
    } else {
        let error = result.err().unwrap_or_else(|| {
            panic!("{feature} {role}: compiled with the selected provider disabled")
        });
        assert_eq!(
            error.kind(),
            io::ErrorKind::Unsupported,
            "{feature} {role}: {error}"
        );
        assert!(
            error.to_string().contains(feature),
            "{feature} {role}: {error}"
        );
    }
}

#[test]
fn wireguard_provider_feature_profiles_validate_client_and_server() {
    for (feature, enabled, amnezia) in [
        ("wireguard", cfg!(feature = "wireguard"), false),
        ("amneziawg", cfg!(feature = "amneziawg"), true),
    ] {
        let mut client = client();
        let mut server = server();
        if amnezia {
            let profile = json!({"version": "3.1"});
            client["protocol"]["amnezia"] = profile.clone();
            server["protocol"]["amnezia"] = profile;
        }
        check_unprepared(&client, feature, enabled);
        for (role, entries) in cases(client, server) {
            check_provider(entries, role, feature, enabled);
        }
    }
}

fn native_cases(profile: Option<Value>) -> [(&'static str, Value); 2] {
    let mut client = client();
    let mut server = server();
    for endpoint in [&mut client, &mut server] {
        endpoint["protocol"]["backend"] = json!("require_native");
        if let Some(amnezia) = &profile {
            endpoint["protocol"]["amnezia"] = amnezia.clone();
        }
    }
    cases(client, server)
}

#[test]
fn wireguard_backend_policy_requires_a_registered_native_adapter() {
    for (profile, protocol) in [
        (None, "WireGuard"),
        (Some(json!({"version": "3.1"})), "AmneziaWG 3.1"),
    ] {
        for (role, entries) in native_cases(profile) {
            let error = validate(entries)
                .err()
                .expect("native policy must fail closed");
            assert_eq!(error.kind(), io::ErrorKind::Unsupported);
            assert_eq!(
                error.to_string(),
                format!("{protocol} {role} native backend unavailable (adapter is not built)")
            );
        }
    }
}

#[cfg(all(feature = "wireguard", feature = "amneziawg"))]
fn mixed_providers() -> ValidatedConfigs {
    let mut client = client();
    client["protocol"]["backend"] = json!("prefer_native");
    let mut server = server();
    server["protocol"]["amnezia"] = json!({"version": "3.1"});
    validate(json!([
        {
            "address": "127.0.0.1:0",
            "protocol": {"type": "socks"},
            "rules": [{"masks": "0.0.0.0/0", "action": "allow", "client_chain": [client]}]
        },
        server
    ]))
    .unwrap()
}

#[cfg(all(feature = "wireguard", feature = "amneziawg"))]
fn check_fallback(client: &WireguardDeviceConfig) {
    use crate::config::wireguard::WireguardProvider;
    use blazecore_domain::data_plane::{Plane, Rejection, Unavailable};
    assert!(client.inbound.is_none());
    let client = client.prepare_backend().unwrap();
    assert_eq!(client.provider, WireguardProvider::GotaTun);
    assert_eq!(
        client.fallback_from,
        Some(Rejection {
            plane: Plane::Native,
            reason: Unavailable::AdapterNotBuilt,
        })
    );
}

#[cfg(all(feature = "wireguard", feature = "amneziawg"))]
#[test]
fn wireguard_backend_policy_preserves_both_providers_in_one_config() {
    use crate::config::wireguard::WireguardProvider;

    let compiled = mixed_providers();
    let [client, server] = compiled.wireguard_endpoints.as_slice() else {
        panic!("expected exactly two active endpoints");
    };
    check_fallback(client);
    assert!(server.inbound.is_some());
    let server = server.prepare_backend().unwrap();
    assert_eq!(server.provider, WireguardProvider::AwgTun);
    assert_eq!(server.fallback_from, None);
}
