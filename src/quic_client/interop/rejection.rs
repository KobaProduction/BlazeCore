use super::*;
#[tokio::test]
async fn sing_box_rejects_wrong_pins_and_untrusted_certificates() {
    for ipv6 in [false, true] {
        for protocol in native_protocols().into_iter().take(2) {
            for tls in [TlsPolicy::WrongPin, TlsPolicy::WebPkiAndPin] {
                reject_tls(protocol.clone(), ipv6, tls).await;
            }
        }
    }
}
async fn reject_tls(protocol: Value, ipv6: bool, tls: TlsPolicy) {
    let peer = peer_with_options(
        protocol,
        PeerOptions {
            ipv6,
            tls,
            ..Default::default()
        },
    )
    .await;
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let error = connection_error(&peer, listener.local_addr().unwrap().port()).await;
    assert_tls_error(error, tls);
    unreached(listener).await;
}
fn assert_tls_error(message: String, tls: TlsPolicy) {
    let expected = match tls {
        TlsPolicy::WrongPin => "unknown server fingerprint",
        TlsPolicy::WebPkiAndPin => "UnknownIssuer",
        _ => unreachable!(),
    };
    assert!(message.contains(expected), "{message}");
}
async fn unreached(listener: TcpListener) {
    assert!(
        tokio::time::timeout(Duration::from_millis(30), listener.accept())
            .await
            .is_err()
    );
}
#[tokio::test]
async fn sing_box_rejects_wrong_credentials_without_target_data() {
    for (kind, protocol) in [
        (
            "hysteria2",
            json!({"type":"hysteria2", "password":"wrong-password"}),
        ),
        (
            "tuic",
            json!({"type":"tuic", "password":"wrong-password", "uuid":"01234567-89ab-4def-8123-456789abcdef"}),
        ),
    ] {
        wrong_credentials(kind, protocol).await;
    }
}
async fn wrong_credentials(kind: &str, protocol: Value) {
    let peer = peer(protocol).await;
    let (chain, resolver) = (&peer.chain, &peer.resolver);
    let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let target = loopback_target(listener.local_addr().unwrap().port());
    timeout(
        Duration::from_secs(5),
        reject(kind, chain, resolver, target),
    )
    .await
    .unwrap();
    unreached(listener).await;
}
async fn reject(
    kind: &str,
    chain: &ClientProxyChain,
    resolver: &Arc<dyn Resolver>,
    target: NetLocation,
) {
    match chain.connect_tcp(target.into(), resolver).await {
        Err(error) if kind == "hysteria2" => {
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied)
        }
        Err(_) => {}
        Ok(mut setup) => {
            assert_eq!(
                kind, "tuic",
                "HY2 must authenticate before publishing a connection"
            );
            assert!(setup.client_stream.read_exact(&mut [0; 1]).await.is_err());
        }
    }
}

async fn connection_error(peer: &Peer, port: u16) -> String {
    let target = loopback_target(port);
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        peer.chain.connect_tcp(target.into(), &peer.resolver),
    )
    .await
    .unwrap();
    let error = match result {
        Err(error) => error,
        Ok(_) => panic!("TLS rejection unexpectedly succeeded"),
    };
    error.to_string()
}
