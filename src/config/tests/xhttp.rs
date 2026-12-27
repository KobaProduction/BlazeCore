use super::*;
async fn load_xhttp_carrier_config(path: &Path, protocol: serde_json::Value) -> Vec<Config> {
    let entries = json!([{
        "address": "127.0.0.1:0",
        "protocol": {"type": "socks"},
        "rules": [{
            "masks": "0.0.0.0/0",
            "action": "allow",
            "client_chain": {"address": "upload.example:443", "protocol": protocol}
        }]
    }]);
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&entries).unwrap(),
    )
    .unwrap();
    load_configs(&[path.to_str().unwrap().into()])
        .await
        .expect("XHTTP carrier fixture must deserialize")
}

fn xhttp_tls_carrier(
    version: &str,
    fingerprint: Option<&str>,
    alpn: Option<&str>,
) -> serde_json::Value {
    let mut tls = json!({
        "type": "tls",
        "protocol": {
            "type": "xhttp",
            "mode": "packet-up",
            "http_version": version,
            "protocol": {"type": "socks"}
        }
    });
    if let Some(fingerprint) = fingerprint {
        tls["fingerprint"] = json!(fingerprint);
    }
    if let Some(alpn) = alpn {
        tls["alpn_protocols"] = json!([alpn]);
    }
    tls
}

async fn check(path: &Path, case: &str, protocol: Value, rejects: bool) {
    let configs = load_xhttp_carrier_config(path, protocol).await;
    let result = compile_configs(configs).await;
    if rejects {
        let error = result
            .err()
            .unwrap_or_else(|| panic!("{case}: compiled a TLS H2 carrier without ALPN"));
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{case}");
        assert_eq!(
            error.to_string(),
            "XHTTP H2 over TLS requires ALPN, but the TLS fingerprint suppresses it",
            "{case}"
        );
    } else {
        let configs = result.unwrap_or_else(|error| panic!("{case}: {error}"));
        assert_eq!(configs.configs.len(), 1, "{case}");
    }
}
fn download(version: &str) -> Value {
    json!({
        "type": "xhttp",
        "mode": "packet-up",
        "http_version": "h1",
        "protocol": {"type": "socks"},
        "download_settings": {
            "address": "download.example:443",
            "http_version": version,
            "security": {
                "type": "tls",
                "fingerprint": "hellorandomizednoalpn",
                "protocol": {"type": "noop"}
            }
        }
    })
}
async fn check_upload(path: &Path, fingerprint: &str) {
    for (version, alpn, rejects) in [
        ("h2", None, true),
        ("auto", None, true),
        ("h1", None, false),
        ("auto", Some("http/1.1"), false),
    ] {
        check(
            path,
            &format!("{fingerprint} upload version={version}, ALPN={alpn:?}"),
            xhttp_tls_carrier(version, Some(fingerprint), alpn),
            rejects,
        )
        .await;
    }
}
async fn check_alpn_capable(path: &Path) {
    for fingerprint in [None, Some("chrome")] {
        check(
            path,
            &format!("ALPN-capable H2 upload with fingerprint {fingerprint:?}"),
            xhttp_tls_carrier("h2", fingerprint, None),
            false,
        )
        .await;
    }
}
#[tokio::test]
async fn xhttp_tls_validation_rejects_native_h2_fingerprints_without_alpn() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("xhttp.json");
    for fingerprint in ["hellorandomizednoalpn", "randomizednoalpn", "android"] {
        check_upload(&path, fingerprint).await;
    }
    check_alpn_capable(&path).await;

    for (version, rejects) in [("h2", true), ("h1", false)] {
        check(
            &path,
            &format!("H1 upload with TLS {version} download"),
            download(version),
            rejects,
        )
        .await;
    }
}

#[tokio::test]
async fn xhttp_tls_validation_preserves_browser_h2_with_no_alpn_native_profile() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("xhttp.json");
    let configs = load_xhttp_carrier_config(
        &path,
        xhttp_tls_carrier("h2", Some("hellorandomizednoalpn"), None),
    )
    .await;
    let validated = super::super::compile_for_runtime(
        configs,
        None,
        false,
        crate::thread_util::WorkerCount::STANDALONE,
        crate::xhttp::browser::Dialer::Check,
    )
    .await
    .expect("browser-delegated packet-up TLS H2 must compile in check mode");
    assert_browser_route(&validated);
}
fn assert_browser_route(validated: &ValidatedConfigs) {
    let [ResolvedConfig::Server(server)] = validated.configs.as_slice() else {
        panic!("expected one resolved listener");
    };
    let rule = server.rules.iter().next().unwrap();
    let tls = outbound_tls(&rule.action);
    let ResolvedClientProxyConfig::Xhttp(xhttp) = tls.protocol.as_ref() else {
        panic!("expected XHTTP inside TLS");
    };
    assert!(matches!(
        &xhttp.browser,
        crate::xhttp::browser::Route::PacketUp(crate::xhttp::browser::Dialer::Check)
    ));
}
