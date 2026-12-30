use super::*;
use crate::resolver::Resolver;
use serde_json::json;
mod quic;
mod tls;
fn local_client(
    config: ResolvedXhttpClientConfig,
    version: XhttpVersion,
    mode: XhttpMode,
) -> Client {
    Client::new(
        config,
        NetLocation::from_str("localhost:443", None).unwrap(),
        version,
        mode,
    )
    .unwrap()
}
async fn upload_abc(client: &Client) -> http::Request<Body> {
    let memory = Memory::new(Arc::new(Budget::new(None)), None);
    let mut packet = memory.reserve_packet(3, 0).unwrap();
    let chunk = packet.copy(b"abc").await.unwrap();
    client.packet_request("abcd", 0, vec![chunk], 3).unwrap()
}

#[tokio::test]
async fn packet_cookies_keep_custom_prefix_before_payload_padding_and_session() {
    let config = crate::config::test_support::from_json(json!({
        "protocol":{"type":"socks"}, "mode":"packet-up", "uplinkDataPlacement":"cookie",
        "headers":{"cOoKiE":"route=blue"}, "uplinkHTTPMethod":"GET",
        "sessionIDPlacement":"cookie", "seqPlacement":"cookie", "xPaddingBytes":8,
        "xPaddingPlacement":"cookie", "xPaddingObfsMode":true
    }))
    .unwrap();
    let client = local_client(config, XhttpVersion::H2, XhttpMode::PacketUp);
    let req = upload_abc(&client).await;
    let cookie = &req.headers()["cookie"];
    assert_eq!(
        cookie,
        "route=blue; x_data_0=YWJj; x_padding=XXXXXXXX; x_session=abcd; x_seq=0"
    );
    assert!(cookie.is_sensitive());
}

fn override_client() -> Client {
    let config = crate::config::test_support::from_json(serde_json::json!({
            "path":"/x", "mode":"packet-up", "protocol":{"type":"socks"},
            "download_settings": {
                "address":"127.0.0.1:9001", "sessionIDPlacement":"header", "sessionIDKey":"down-session",
                "seqPlacement":"query", "xPaddingBytes":128,
                "padding":{"xPaddingObfsMode":true,"xPaddingPlacement":"cookie","xPaddingKey":"down-pad"}
            }
        })).unwrap();
    Client::new(
        config,
        NetLocation::from_str("127.0.0.1:9000", None).unwrap(),
        XhttpVersion::H1,
        XhttpMode::PacketUp,
    )
    .unwrap()
}
#[test]
fn download_can_override_padding_and_session_placement() {
    let client = override_client();
    let receive = client.request("session", None, false, Body::Empty).unwrap();
    assert_eq!(receive.uri().path(), "/x");
    assert_eq!(receive.headers()["down-session"], "session");
    assert_eq!(
        receive.headers()["cookie"],
        format!("down-pad={}", "X".repeat(128))
    );
    let send = client
        .request("session", Some(1), true, Body::Empty)
        .unwrap();
    assert_eq!(send.uri().path(), "/x/session/1");
    assert!(send.headers().contains_key("referer"));
}
#[test]
fn sudoku_mask_carriers_preserve_security_scheme_and_disabled_sni() {
    let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
    let xhttp = json!({"type":"xhttp","protocol":{"type":"socks"}});
    let mask = |protocol| json!({"type":"sudoku_mask","protocol":protocol});
    for (protocol, secure, count) in [
        (mask(xhttp.clone()), false, 1),
        (mask(mask(xhttp.clone())), false, 2),
        (mask(json!({"type":"tls","protocol":xhttp})), true, 1),
        (mask(mask(json!({"type":"tls","protocol":xhttp}))), true, 2),
    ] {
        let client = masked(protocol, resolver.clone());
        check_mask(&client, secure, count);
    }
    let client = masked(
        mask(json!({"type":"tls","sni_hostname":null,"protocol":xhttp})),
        resolver,
    );
    let Security::Tls { config, .. } = &client.security else {
        panic!("expected TLS")
    };
    assert!(!config.enable_sni);
}
fn masked(protocol: serde_json::Value, resolver: Arc<dyn Resolver>) -> Arc<Client> {
    let config = crate::config::test_support::from_json(
        json!({"address":"origin.example:443","protocol":protocol}),
    )
    .unwrap();
    let (client, _) = super::super::connector::build(
        &config,
        resolver.clone(),
        &crate::resources::test_support::new_scope(Default::default()),
    )
    .unwrap()
    .unwrap();
    client
}
fn check_mask(client: &Client, secure: bool, count: usize) {
    assert_eq!(client.masks.len(), count);
    let request = client.request("session", None, false, Body::Empty).unwrap();
    assert_eq!(
        request.uri().scheme_str(),
        Some(if secure { "https" } else { "http" })
    );
    if let Security::Tls { name, .. } = &client.security {
        assert_eq!(name.to_str(), "origin.example");
    }
}
#[test]
fn default_client_admission_is_uncapped() {
    let config =
        crate::config::test_support::from_json(json!({"protocol": {"type": "socks"}})).unwrap();
    let client = local_client(config, XhttpVersion::H2, XhttpMode::PacketUp);
    for (budget, count) in [
        (&client.budgets.admission, 1025),
        (&client.budgets.pending, 257),
        (&client.budgets.requests, 4097),
        (&client.budgets.memory, 64 * 1024 * 1024 + 1),
    ] {
        assert_eq!(budget.limit(), None);
        let permit = budget.acquire(count).unwrap();
        assert_eq!(budget.snapshot().active, count);
        drop(permit);
        assert_eq!(budget.snapshot().active, 0);
    }
}
#[tokio::test]
async fn one_xmux_client_can_use_multiple_saturated_quic_carriers() {
    quic::saturation().await;
}
#[tokio::test]
async fn h3_initial_reservation_is_counted_before_pool_reuse() {
    for exhausted in [false, true] {
        quic::reservation(exhausted).await;
    }
}

#[tokio::test]
async fn h3_retired_packet_lane_releases_its_slot_before_replacement() {
    tokio::time::timeout(Duration::from_secs(5), quic::replacement())
        .await
        .unwrap();
}
#[tokio::test]
async fn outbound_tls_factory_preserves_scoped_roots_pins_name_and_carrier_alpn() {
    tls::trust().await;
}
#[test]
fn outbound_tls_factory_rejects_empty_webpki_roots_but_allows_pin_only() {
    tls::empty_roots();
}
#[test]
fn tls_connector_preserves_key_exchange_policy() {
    tls::key_exchange();
}
