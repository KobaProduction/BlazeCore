use super::{PROTECTED, Process, replace_config, socks_connection};
use serde_json::{Value, json};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: protected.test\r\n\r\n";

fn config(proxy: SocketAddr, origin: SocketAddr, spelling: &str) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "host-case": {"strategy": "http_host_case", "host_spelling": spelling}
        }}},
        {
            "address": proxy,
            "protocol": {"type": "socks"},
            "rules": [{
                "conditions": {"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]},
                "anti_dpi": "host-case",
                "override_address": origin,
            }]
        }
    ])
}

async fn open_flow(
    proxy: SocketAddr,
    origin: &TcpListener,
    spelling: &str,
) -> (TcpStream, TcpStream) {
    timeout(Duration::from_secs(5), async {
        let client = async {
            let mut stream = socks_connection(proxy, PROTECTED).await;
            stream.write_all(REQUEST).await.unwrap();
            stream
        };
        let (client, accepted) = tokio::join!(client, origin.accept());
        let (mut upstream, _) = accepted.unwrap();
        let mut received = [0; REQUEST.len()];
        upstream.read_exact(&mut received).await.unwrap();
        let expected = format!("GET / HTTP/1.1\r\n{spelling}: protected.test\r\n\r\n");
        assert_eq!(&received, expected.as_bytes());
        (client, upstream)
    })
    .await
    .expect("SOCKS flow did not reach the local origin")
}

async fn exchange(client: &mut TcpStream, upstream: &mut TcpStream) {
    timeout(Duration::from_secs(5), async {
        client.write_all(REQUEST).await.unwrap();
        let mut observed = [0; REQUEST.len()];
        upstream.read_exact(&mut observed).await.unwrap();
        assert_eq!(&observed, REQUEST);
        upstream.write_all(b"ok").await.unwrap();
        let mut response = [0; 2];
        client.read_exact(&mut response).await.unwrap();
        assert_eq!(&response, b"ok");
    })
    .await
    .expect("established flow stopped forwarding")
}

#[tokio::test]
async fn anti_dpi_profile_reload_updates_new_flows_and_retains_established_flows() {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_addr = origin.local_addr().unwrap();
    let (proxy_addr, mut process, _directory, path) = start_reload(origin_addr).await;
    let (mut client, mut upstream) = open_flow(proxy_addr, &origin, "hOsT").await;

    replace_config(&path, &config(proxy_addr, origin_addr, "invalid"));
    process
        .wait_for("Reload rejected; current servers retained")
        .await;
    drop(open_flow(proxy_addr, &origin, "hOsT").await);
    exchange(&mut client, &mut upstream).await;

    replace_config(&path, &config(proxy_addr, origin_addr, "HOST"));
    process.wait_for("Servers ready").await;
    drop(open_flow(proxy_addr, &origin, "HOST").await);
    exchange(&mut client, &mut upstream).await;
}

async fn start_reload(
    origin_addr: SocketAddr,
) -> (SocketAddr, Process, tempfile::TempDir, std::path::PathBuf) {
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = reservation.local_addr().unwrap();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    replace_config(&path, &config(proxy_addr, origin_addr, "hOsT"));
    drop(reservation);
    let mut process = Process::start(&path, &[]);
    process.wait_for("Servers ready").await;
    (proxy_addr, process, directory, path)
}

#[cfg(unix)]
#[tokio::test]
async fn runtime_config_edit_switches_disables_and_restores_anti_dpi_for_new_flows() {
    let (origin, proxy, mut fixture, binding) = open_admin_case().await;
    let original = fixture.runtime().await;
    let (mut client, mut upstream) = open_flow(proxy, &origin, "hOsT").await;
    invalid_edit(&fixture, &original, &binding).await;
    drop(open_flow(proxy, &origin, "hOsT").await);
    let switched = switch_profile(&fixture, &original, &binding).await;
    assert_stale(&fixture, &original, &binding).await;
    drop(open_flow(proxy, &origin, "HOST").await);
    exchange(&mut client, &mut upstream).await;
    reload_and_disable(&mut fixture, proxy, &origin, switched, binding).await;
    drop(open_flow(proxy, &origin, "Host").await);
    fixture.assert_file_unchanged();

    fixture.reset().await;
    drop(open_flow(proxy, &origin, "hOsT").await);
}

#[cfg(unix)]
async fn open_admin_case() -> (TcpListener, SocketAddr, AdminFixture, String) {
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reservation = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = reservation.local_addr().unwrap();
    let config = config(proxy, origin.local_addr().unwrap(), "hOsT");
    let document = blazecore_test_support::config::document(&config);
    let inbound = document["inbounds"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap();
    let routing = inbound["routing"].as_str().unwrap();
    let binding = format!("/routing/{routing}/rules/0/anti_dpi");
    drop(reservation);

    let fixture = AdminFixture::start(document).await;
    (origin, proxy, fixture, binding)
}

#[cfg(unix)]
async fn invalid_edit(fixture: &AdminFixture, original: &Value, binding: &str) {
    let invalid = json!([
        set(
            "/settings/anti_dpi_profiles/host-case/host_spelling",
            "HOST"
        ),
        set(binding, "unknown-profile"),
    ]);
    assert_eq!(fixture.edit(original, invalid).await.0, 422);
    assert_eq!(fixture.runtime().await, *original);
}

#[cfg(unix)]
async fn switch_profile(fixture: &AdminFixture, original: &Value, binding: &str) -> Value {
    fixture
        .apply(
            original,
            json!([
                set(
                    "/settings/anti_dpi_profiles/new~1case~0",
                    json!({
                        "strategy": "http_host_case", "host_spelling": "HOST"
                    })
                ),
                set(binding, "new/case~"),
            ]),
        )
        .await
}

#[cfg(unix)]
async fn assert_stale(fixture: &AdminFixture, original: &Value, binding: &str) {
    assert_eq!(
        fixture
            .edit(original, json!([set(binding, "host-case")]))
            .await
            .0,
        409
    );
}

#[cfg(unix)]
async fn reload_and_disable(
    fixture: &mut AdminFixture,
    proxy: SocketAddr,
    origin: &TcpListener,
    switched: Value,
    binding: String,
) {
    fixture.process.wait_for("Servers ready").await;
    fixture.process.signal(libc::SIGHUP);
    fixture.process.wait_for("Servers ready").await;
    drop(open_flow(proxy, origin, "HOST").await);
    let after_signal = fixture.runtime().await;
    assert_eq!(after_signal["epoch"], switched["epoch"]);

    fixture
        .apply(
            &after_signal,
            json!([
                {"op": "remove", "path": binding},
                {"op": "remove", "path": "/settings/anti_dpi_profiles/new~1case~0"},
            ]),
        )
        .await;
}

#[cfg(unix)]
use crate::clash_api::runtime_config::{AdminFixture, set};
