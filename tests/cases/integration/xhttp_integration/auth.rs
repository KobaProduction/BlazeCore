use super::*;

#[cfg(feature = "optional-peer-tests")]
pub(super) async fn matching_headers() -> fixture::Result {
    let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
    let target: SocketAddr = ([127, 0, 0, 1], echo.local_addr().port()).into();
    let mut fixture = Fixture::new().await?;
    fixture.matching_headers = Some(json!({"X-Tunnel-Key":"test-secret"}));
    accept_headers(&fixture, target).await?;
    reject_headers(&fixture).await
}

pub(super) async fn reject_wrong_credentials(cases: &[(Peer, bool)]) -> fixture::Result {
    for &(peer, blazecore_client) in cases {
        let fixture = Fixture::new().await?;
        for mode in ["packet-up", "stream-up", "stream-one"] {
            let case = fixture::Case {
                peer,
                blazecore_client,
                version: "h2",
                protocol: "vless",
                mode,
            };
            reject_case(&fixture, case).await?;
        }
    }
    Ok(())
}

fn set_wrong_id(client: &mut serde_json::Value, blazecore_client: bool) {
    let wrong = json!("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
    if blazecore_client {
        fixture::blazecore_xhttp(client)["protocol"]["user_id"] = wrong;
    } else {
        client["outbounds"][0]["settings"]["vnext"][0]["users"][0]["id"] = wrong;
    }
}
async fn reject_case(fixture: &Fixture, case: fixture::Case<'_>) -> fixture::Result {
    let (peer, mode, blazecore_client) = (case.peer, case.mode, case.blazecore_client);
    let destination = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
    let target = ([127, 0, 0, 1], destination.local_addr()?.port()).into();
    let pair = fixture
        .start_with_client_patch(case, |client| set_wrong_id(client, blazecore_client))
        .await?;
    assert_rejected(pair.socks, target).await.map_err(|error| {
        format!("{peer:?}, blazecore_client={blazecore_client}, {mode}: {error}")
    })?;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), destination.accept())
            .await
            .is_err(),
        "{peer:?}, blazecore_client={blazecore_client}, {mode}: rejected request dialed the target"
    );
    drop(pair);
    assert_accepted(fixture, case).await
}
async fn assert_accepted(fixture: &Fixture, case: fixture::Case<'_>) -> fixture::Result {
    let echo = start_tcp_stream_echo_server("0.0.0.0", 0).await?;
    let good = fixture.start(case).await?;
    tokio::time::timeout(
        Duration::from_secs(5),
        exchange(
            good.socks,
            ([127, 0, 0, 1], echo.local_addr().port()).into(),
            83,
        ),
    )
    .await??;
    Ok(())
}

#[cfg(feature = "optional-peer-tests")]
async fn start_headers(
    fixture: &Fixture,
    version: &str,
    mode: &str,
    key: Option<&str>,
) -> fixture::Result<fixture::Pair> {
    let peer = Peer::Xray;
    fixture
        .start_with_client_patch(
            fixture::Case {
                peer,
                blazecore_client: false,
                protocol: "vless",
                version,
                mode,
            },
            move |client| {
                let Some(key) = key else { return };
                let headers = json!({"X-Tunnel-Key":key});
                // With extra set, Xray keeps only host/path/mode from top-level xhttpSettings.
                client["outbounds"][0]["streamSettings"]["xhttpSettings"]["extra"]["headers"] =
                    headers;
            },
        )
        .await
}
#[cfg(feature = "optional-peer-tests")]
const HEADER_CASES: [(&str, &str); 5] = [
    ("h2", "packet-up"),
    ("h2", "stream-up"),
    ("h2", "stream-one"),
    ("h1", "packet-up"),
    ("h3", "packet-up"),
];

#[cfg(feature = "optional-peer-tests")]
async fn accept_headers(fixture: &Fixture, target: SocketAddr) -> fixture::Result {
    let peer = Peer::Xray;
    for (version, mode) in HEADER_CASES {
        eprintln!("XHTTP matching headers: {peer:?} {version} {mode}");
        let pair = start_headers(fixture, version, mode, Some("test-secret")).await?;
        tokio::time::timeout(Duration::from_secs(30), async {
            tokio::try_join!(
                exchange(pair.socks, target, 0),
                exchange(pair.socks, target, 1),
            )?;
            exchange(pair.socks, target, 2).await
        })
        .await??;
    }
    Ok(())
}
#[cfg(feature = "optional-peer-tests")]
async fn reject_headers(fixture: &Fixture) -> fixture::Result {
    let peer = Peer::Xray;
    for key in [None, Some("wrong-secret")] {
        let destination = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
        let target = ([127, 0, 0, 1], destination.local_addr()?.port()).into();
        let pair = start_headers(fixture, "h2", "packet-up", key).await?;
        assert_rejected(pair.socks, target)
            .await
            .map_err(|error| format!("{peer:?}, header {key:?}: {error}"))?;
        assert!(
            tokio::time::timeout(Duration::from_millis(100), destination.accept())
                .await
                .is_err(),
            "{peer:?}, header {key:?}: rejected request dialed the target"
        );
    }
    Ok(())
}
