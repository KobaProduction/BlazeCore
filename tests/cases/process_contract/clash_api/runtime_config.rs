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

#[tokio::test]
async fn runtime_config_edit_requires_private_authorization_and_rejects_unrelated_paths() {
    let fixture = AdminFixture::start(json!({"version": 1})).await;
    let original = fixture.runtime().await;
    let changes = json!([set(
        "/settings/anti_dpi_profiles/new",
        json!({
            "strategy": "http_host_case", "host_spelling": "HOST"
        })
    )]);
    let body = edit_body(&original, changes);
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
    assert_eq!(fixture.request("PUT", EDIT_PATH, Value::Null).await.0, 405);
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

            let mut server = wireguard::server(wireguard_port);
            server["name"] = json!("vpn");
            let mut outbound = wireguard::client(wireguard_port);
            let inline = amnezia.is_some();
            if let Some(amnezia) = amnezia {
                server["protocol"]["amnezia"] = amnezia.clone();
                outbound["client_chains"][0]["protocol"]["amnezia"] = amnezia;
            }
            let server = blazecore_test_support::config::document(&json!([server]));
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
        let (status, _) = tunnel
            .server
            .edit(
                &original,
                json!([
                    set(
                        "/inbounds/vpn/listen",
                        occupied.local_addr().unwrap().to_string()
                    ),
                    set(
                        "/inbounds/vpn/protocol/peers/0/public_key",
                        wireguard::public(44)
                    ),
                ]),
            )
            .await;
        assert_eq!(status, 422);
        tunnel
            .server
            .process
            .wait_for("Reload rejected; previous servers restored")
            .await;
        assert_eq!(tunnel.server.runtime().await, original);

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
    #[tokio::test]
    async fn runtime_config_edit_rotates_wireguard_peer_and_client_keys() {
        let tunnel = Tunnel::start(None).await;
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

    #[cfg(feature = "amneziawg")]
    #[tokio::test]
    async fn runtime_config_edit_replaces_amnezia_parameters_on_both_ends() {
        let tunnel = Tunnel::start(Some(json!({"version": "3.1", "h1": 201}))).await;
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
}
