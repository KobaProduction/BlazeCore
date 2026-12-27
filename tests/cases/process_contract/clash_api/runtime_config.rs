use super::{Process, SECRET, request_io};
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use tokio::net::UnixStream;

const EDIT_PATH: &str = "/v1/runtime/config";
const RUNTIME_PATH: &str = "/v1/runtime";
const AUTH: &str = "authorization";

pub(crate) struct AdminFixture {
    pub(crate) process: Process,
    _directory: tempfile::TempDir,
    config_file: PathBuf,
    socket: PathBuf,
    original: Vec<u8>,
}

impl AdminFixture {
    pub(crate) async fn start(mut config: Value) -> Self {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let config_file = directory.path().join("config.json");
        let socket = directory.path().join("api.sock");
        config["management"]["listeners"]["admin"] = json!({
            "path": socket, "management_api": true, "secret": SECRET,
        });
        let original = serde_json::to_vec(&config).unwrap();
        std::fs::write(&config_file, &original).unwrap();
        let mut process = Process::start(&config_file, &["--no-reload"]);
        process.wait_for("Servers ready").await;
        Self {
            process,
            _directory: directory,
            config_file,
            socket,
            original,
        }
    }

    pub(crate) async fn runtime(&self) -> Value {
        let (status, body) = self.request("GET", RUNTIME_PATH, Value::Null).await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);
        body
    }

    pub(crate) async fn edit(&self, runtime: &Value, changes: Value) -> (u16, Value) {
        self.request("PATCH", EDIT_PATH, edit_body(runtime, changes))
            .await
    }

    pub(crate) async fn apply(&self, runtime: &Value, changes: Value) -> Value {
        let (status, applied) = self.edit(runtime, changes).await;
        assert_eq!(status, 200, "{applied}");
        assert_eq!(applied["epoch"], runtime["epoch"]);
        assert!(applied["generation"].as_u64().unwrap() > runtime["generation"].as_u64().unwrap());
        applied
    }

    pub(crate) async fn reset(&self) {
        let runtime = self.runtime().await;
        let (status, _) = self
            .request(
                "POST",
                "/v1/runtime/reload",
                json!({"epoch": runtime["epoch"], "generation": runtime["generation"]}),
            )
            .await;
        assert_eq!(status, 200);
    }

    pub(crate) fn assert_file_unchanged(&self) {
        assert_eq!(std::fs::read(&self.config_file).unwrap(), self.original);
    }

    async fn request(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
        let stream = UnixStream::connect(&self.socket).await.unwrap();
        let token = format!("Bearer {SECRET}");
        let (status, headers, body) =
            request_io(stream, method, path, body, &[(AUTH, &token)]).await;
        assert_eq!(headers["cache-control"], "no-store");
        (status, body)
    }
}

fn edit_body(runtime: &Value, changes: Value) -> Value {
    json!({"epoch": runtime["epoch"], "generation": runtime["generation"], "changes": changes})
}

pub(crate) fn set(path: &str, value: impl Into<Value>) -> Value {
    json!({"op": "set", "path": path, "value": value.into()})
}

#[cfg(all(target_os = "linux", feature = "flow-stack"))]
#[tokio::test]
#[ignore = "requires /dev/net/tun and CAP_NET_ADMIN in a private network namespace"]
async fn runtime_tun_keeps_interface_across_switches_and_rejects_mixed_patch() {
    let fixture = AdminFixture::start(tun_config()).await;
    let interface = || {
        // SAFETY: if_nametoindex reads the provided NUL-terminated static name.
        unsafe { libc::if_nametoindex(c"bc-test0".as_ptr()) }
    };
    let index = interface();
    assert_ne!(index, 0);
    let mut state = fixture.runtime().await;
    let path = "/routing/main/default/target";
    let rejected = json!([set(path, "west"), set("/inbounds/test/tun/mtu", 1400)]);
    let (status, error) = fixture.edit(&state, rejected).await;
    assert_eq!(status, 422);
    assert_eq!(error["fields"], json!(["/inbounds/test/tun/mtu"]));
    assert_eq!(fixture.runtime().await, state);
    for target in ["west", "east"].into_iter().cycle().take(100) {
        state = fixture.apply(&state, json!([set(path, target)])).await;
        assert_eq!(interface(), index);
    }
    fixture.assert_file_unchanged();
}

#[tokio::test]
async fn runtime_config_edit_nested_policy_rejects_bad_candidate_then_rolls_back() {
    let (entry, address) = super::reserve_address();
    let config = nested_policy(address);
    drop(entry);
    let fixture = AdminFixture::start(config).await;
    let original = fixture.runtime().await;
    let path = "/inbounds/entry/protocol/targets/0/override_rules";
    let candidate = json!([set(path, "block-all")]);
    preview(&fixture, &original, &candidate).await;

    let applied = fixture.apply(&original, candidate.clone()).await;
    assert_eq!(fixture.edit(&original, candidate).await.0, 409);
    let invalid = json!([set(path, "missing-policy")]);
    assert_eq!(fixture.edit(&applied, invalid).await.0, 422);
    assert_eq!(fixture.runtime().await["generation"], applied["generation"]);
    rollback(&fixture, applied).await;
    fixture.assert_file_unchanged();
}

async fn preview(
    fixture: &AdminFixture,
    original: &serde_json::Value,
    candidate: &serde_json::Value,
) {
    let (status, preview) = fixture
        .request(
            "POST",
            "/v1/runtime/config/preview",
            edit_body(original, candidate.clone()),
        )
        .await;
    assert_eq!(status, 200, "{preview}");
    assert_eq!(preview["changed_sections"], json!(["inbounds"]));
    assert_eq!(fixture.runtime().await, *original);
}

async fn rollback(fixture: &AdminFixture, applied: serde_json::Value) {
    let (status, restored) = fixture
        .request("POST", "/v1/runtime/config/rollback", applied)
        .await;
    assert_eq!(status, 200, "{restored}");
    let (status, inspected) = fixture.request("GET", EDIT_PATH, Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(inspected["generation"], restored["generation"]);
    assert_eq!(inspected["dirty"], false);
}

#[tokio::test]
async fn runtime_config_edit_requires_private_authorization_and_rejects_unrelated_paths() {
    let fixture = AdminFixture::start(json!({"version": 1})).await;
    let original = fixture.runtime().await;
    let changes = private_changes();
    let body = edit_body(&original, changes);
    check_authorization(&fixture, body).await;
    assert_eq!(fixture.request("PUT", EDIT_PATH, Value::Null).await.0, 400);
    assert_eq!(
        fixture
            .edit(
                &original,
                json!([set("/management/listeners/admin/secret", "new")])
            )
            .await
            .0,
        422
    );
    assert_eq!(fixture.runtime().await, original);
}

async fn check_authorization(fixture: &AdminFixture, body: serde_json::Value) {
    let stream = UnixStream::connect(&fixture.socket).await.unwrap();
    let (status, _, _) = request_io(stream, "PATCH", EDIT_PATH, body.clone(), &[]).await;
    assert_eq!(status, 401);

    let stream = UnixStream::connect(&fixture.socket).await.unwrap();
    let token = format!("Bearer {SECRET}");
    let (status, _, _) = request_io(
        stream,
        "PATCH",
        EDIT_PATH,
        body,
        &[(AUTH, &token), ("origin", "https://example.test")],
    )
    .await;
    assert_eq!(status, 403);
}

#[cfg(all(
    any(feature = "wireguard", feature = "amneziawg"),
    any(feature = "flow-stack", not(target_os = "linux"))
))]
mod tunnel {
    use super::*;
    use crate::wireguard_support as wireguard;
    use blazecore_test_support::{
        socks5::{Socks5UdpAssociation, SocksDestination},
        wireguard::EchoTargets,
    };
    use std::time::Duration;

    #[cfg(feature = "wireguard")]
    fn invalid_change(occupied: &std::net::UdpSocket) -> Value {
        json!([
            set(
                "/inbounds/vpn/listen",
                occupied.local_addr().unwrap().to_string()
            ),
            set(
                "/inbounds/vpn/protocol/peers/0/public_key",
                wireguard::public(44)
            ),
        ])
    }

    struct Tunnel {
        server: AdminFixture,
        client: AdminFixture,
        echo: EchoTargets,
        port: u16,
    }

    impl Tunnel {
        async fn start(amnezia: Option<Value>) -> Self {
            let reservation = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
            let wireguard_port = reservation.local_addr().unwrap().port();
            let (entry, address) = super::super::reserve_address();
            let port = address.port();
            let (server, client) = Self::tunnel_config(wireguard_port, port, amnezia);
            drop(reservation);
            let server = AdminFixture::start(server).await;
            drop(entry);
            let client = AdminFixture::start(client).await;
            let echo = EchoTargets::new(false).await.unwrap();
            echo.check(port, None).await.unwrap();
            Self {
                server,
                client,
                echo,
                port,
            }
        }

        fn tunnel_config(wireguard_port: u16, port: u16, amnezia: Option<Value>) -> (Value, Value) {
            let mut server = wireguard::server(wireguard_port);
            server["name"] = json!("vpn");
            let mut outbound = wireguard::client(wireguard_port);
            let inline = amnezia.is_some();
            if let Some(amnezia) = amnezia {
                server["protocol"]["amnezia"] = amnezia.clone();
                outbound["client_chains"][0]["protocol"]["amnezia"] = amnezia;
            }
            let server = blazecore_test_support::config::document(&json!([server]));
            let client = Self::client_config(port, outbound, inline);
            (server, client)
        }

        fn client_config(port: u16, outbound: serde_json::Value, inline: bool) -> Value {
            let mut client =
                blazecore_test_support::config::document(&json!([wireguard::socks(port)]));
            let leaf = &outbound["client_chains"][0];
            if inline {
                client["groups"]["wg"] = json!({"client_chain": leaf});
            } else {
                client["outbounds"]["wg"] = json!({
                    "server": leaf["address"],
                    "protocol": leaf["protocol"],
                });
            }
            client
        }

        async fn assert_old_client_cannot_reach_origin(&self) {
            let association = Socks5UdpAssociation::connect("127.0.0.1", self.port)
                .await
                .unwrap();
            let result = association
                .send_to_with_timeout(
                    SocksDestination::Ip(self.echo.udp()),
                    b"old tunnel",
                    Duration::from_secs(2),
                )
                .await;
            assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        }

        async fn assert_new_client_reaches_origin(&self) {
            self.echo.check(self.port, None).await.unwrap();
            self.server.assert_file_unchanged();
            self.client.assert_file_unchanged();
        }
    }

    #[cfg(feature = "wireguard")]
    #[tokio::test]
    async fn runtime_config_edit_restores_the_old_tunnel_after_activation_failure() {
        let mut tunnel = Tunnel::start(None).await;
        let occupied = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let original = tunnel.server.runtime().await;
        check_failure(&mut tunnel, &occupied, &original).await;

        tunnel.client.reset().await;
        tunnel.assert_new_client_reaches_origin().await;

        tunnel
            .server
            .apply(&original, json!([set("/inbounds/vpn/protocol/mtu", 1280),]))
            .await;
        tunnel.client.reset().await;
        tunnel.assert_new_client_reaches_origin().await;
    }

    #[cfg(feature = "wireguard")]
    async fn check_failure(
        tunnel: &mut Tunnel,
        occupied: &std::net::UdpSocket,
        original: &serde_json::Value,
    ) {
        let (status, _) = tunnel.server.edit(original, invalid_change(occupied)).await;
        assert_eq!(status, 422);
        tunnel
            .server
            .process
            .wait_for("Reload rejected; previous servers restored")
            .await;
        assert_eq!(tunnel.server.runtime().await, *original);
    }

    #[cfg(feature = "wireguard")]
    #[tokio::test]
    async fn runtime_config_edit_rotates_wireguard_peer_and_client_keys() {
        let tunnel = Tunnel::start(None).await;
        rotate_keys(&tunnel).await;
        tunnel.assert_old_client_cannot_reach_origin().await;

        let original = tunnel.client.runtime().await;
        tunnel
            .client
            .apply(
                &original,
                json!([set(
                    "/outbounds/wg/protocol/private_key",
                    wireguard::key(44)
                ),]),
            )
            .await;
        tunnel.assert_new_client_reaches_origin().await;
    }

    #[cfg(feature = "wireguard")]
    async fn rotate_keys(tunnel: &Tunnel) {
        let original = tunnel.server.runtime().await;
        tunnel
            .server
            .apply(
                &original,
                json!([set(
                    "/inbounds/vpn/protocol/peers/0/public_key",
                    wireguard::public(44)
                ),]),
            )
            .await;
    }

    #[cfg(feature = "amneziawg")]
    #[tokio::test]
    async fn runtime_config_edit_replaces_amnezia_parameters_on_both_ends() {
        let tunnel = Tunnel::start(Some(json!({"version": "3.1", "h1": 201}))).await;
        update_parameters(&tunnel).await;
        tunnel.assert_old_client_cannot_reach_origin().await;

        let original = tunnel.client.runtime().await;
        tunnel
            .client
            .apply(
                &original,
                json!([
                    set("/groups/wg/client_chain/protocol/amnezia/h1", 401),
                    set("/groups/wg/client_chain/protocol/amnezia/h2", 402),
                ]),
            )
            .await;
        tunnel.assert_new_client_reaches_origin().await;
    }

    #[cfg(feature = "amneziawg")]
    async fn update_parameters(tunnel: &Tunnel) {
        let original = tunnel.server.runtime().await;
        tunnel
            .server
            .apply(
                &original,
                json!([
                    set("/inbounds/vpn/protocol/amnezia/h1", 401),
                    set("/inbounds/vpn/protocol/amnezia/h2", 402),
                ]),
            )
            .await;
    }
}

#[cfg(all(target_os = "linux", feature = "flow-stack"))]
fn tun_config() -> Value {
    json!({
        "version":1,
        "inbounds":{"test":{"tun":{"device_name":"bc-test0","address":"10.77.0.1",
            "netmask":"255.255.255.0","destination":"10.77.0.2","mtu":1500},"routing":"main"}},
        "outbounds":{"east":{"protocol":{"type":"direct"}},"west":{"protocol":{"type":"direct"}}},
        "routing":{"main":{"rules":[],"default":{"type":"route","target":"east"}}}
    })
}

fn nested_policy(address: std::net::SocketAddr) -> Value {
    json!({
        "version": 1,
        "inbounds": {"entry": {
            "listen": address.to_string(),
            "protocol": {"type": "websocket", "targets": [
                {"protocol": {"type": "socks"}, "override_rules": "allow-all-direct"}
            ]},
            "routing": "block-all"
        }}
    })
}

fn private_changes() -> Value {
    json!([set(
        "/settings/anti_dpi_profiles/new",
        json!({
            "strategy": "http_host_case", "host_spelling": "HOST"
        })
    )])
}
