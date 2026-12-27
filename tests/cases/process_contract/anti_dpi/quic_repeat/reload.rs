use super::*;

pub(super) async fn release() {
    let mut stand = ReloadStand::start().await;
    let old = stand.original().await;
    stand.check_retained(&old).await;
    let new = stand.commit(&old).await;
    let fresh = stand.check_generations(&old, &new).await;
    stand.close_original(old, &new, fresh).await;
}

fn association_generations(snapshot: &Value, association: &Socks5UdpAssociation) -> Vec<u64> {
    let source_port = association
        .socket()
        .local_addr()
        .unwrap()
        .port()
        .to_string();
    snapshot["connections"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|flow| {
            flow["metadata"]["network"] == "udp" && flow["metadata"]["sourcePort"] == source_port
        })
        .map(|flow| flow["blazecoreGeneration"].as_u64().unwrap())
        .collect()
}

fn rules_generation(snapshot: &[u8]) -> u64 {
    let response: Value = serde_json::from_slice(snapshot).unwrap();
    response["blazecoreGeneration"].as_u64().unwrap()
}

async fn bind_after_release(address: SocketAddr) -> UdpSocket {
    timeout(Duration::from_secs(3), async {
        loop {
            match UdpSocket::bind(address).await {
                Ok(socket) => return socket,
                Err(error) if error.kind() == ErrorKind::AddrInUse => {
                    sleep(Duration::from_millis(20)).await;
                }
                Err(error) => panic!("checking UDP socket {address}: {error}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("UDP socket {address} was not released"))
}

fn reload_config(
    old_cap: usize,
    address: std::net::SocketAddr,
    controller: std::net::SocketAddr,
    origin: &tokio::net::UdpSocket,
) -> Value {
    json!([
        {"global_settings": {"anti_dpi_profiles": {
            "repeat": {"strategy": "quic_initial_repeat", "max_repeat_payload_bytes": old_cap},
        }}},
        {"client_group": "strict-quic", "client_chain": "direct",
         "anti_dpi": {"udp": {"quic": "repeat", "unmatched": "reject"}}},
        {"address": address, "protocol": {"type": "socks"}, "sniff": false, "rules": [{
            "conditions": {"any": [{"protocol": "quic"}, {"domain": [PROTECTED]}]},
            "client_chain": "strict-quic", "override_address": origin.local_addr().unwrap(),
        }]},
        {"clash_api_address": controller, "secret": SECRET},
    ])
}

struct ReloadStand {
    packet: Vec<u8>,
    origin: UdpSocket,
    destination: SocksDestination,
    running: RunningProxy,
}
struct Flow {
    socket: Socks5UdpAssociation,
    peer: SocketAddr,
    generation: u64,
}
fn expected_plan(cap: usize) -> [Option<Value>; 2] {
    [
        Some(json!({
            "udp_protocols": {"quic": "quic_initial_repeat", "unmatched": "reject"},
            "max_repeat_payload_bytes": cap,
            "udp_repeats": {"quic": {
                "repeat_copies": 1, "repeat_delay_ms": null, "repeat_window_ms": 300,
                "max_repeat_payload_bytes": cap, "max_initial_datagrams": 4,
            }},
        })),
        None,
    ]
}
impl ReloadStand {
    async fn exchange(
        &self,
        socket: &Socks5UdpAssociation,
        packet: &[u8],
        copies: usize,
    ) -> SocketAddr {
        exchange_to(
            socket,
            &self.origin,
            self.destination.clone(),
            packet,
            copies,
        )
        .await
    }

    async fn start() -> Self {
        let packet = quinn_initial().await;
        let old_cap = packet.len();

        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let running = start_reload(old_cap, &origin).await;

        let destination = SocksDestination::Hostname(PROTECTED.into(), 443);
        Self {
            packet,
            origin,
            destination,
            running,
        }
    }
    async fn original(&mut self) -> Flow {
        let old_cap = self.packet.len();

        let before = rules_snapshot(self.running.controller).await;
        let old_generation = rules_generation(&before);
        assert_eq!(configured_anti_dpi_plans(&before), expected_plan(old_cap));

        let old = opens(self.running.address).await;
        let old_peer = self.exchange(&old, &self.packet, 2).await;
        self.reject_update(&before).await;
        Flow {
            socket: old,
            peer: old_peer,
            generation: old_generation,
        }
    }
    async fn reject_update(&mut self, before: &[u8]) {
        let new_cap = self.packet.len() - 1;

        self.running.config[0]["global_settings"]["anti_dpi_profiles"]["repeat"]["max_repeat_payload_bytes"] =
            json!(new_cap);
        let mut invalid = self.running.config.clone();
        invalid[2]["rules"][0]["conditions"] = json!({"protocol": "discord"});
        replace_config(&self.running.path, &invalid);
        self.running
            .proxy
            .wait_for("anti_dpi strict UDP protocol map rejects every possible match for this rule")
            .await;
        assert_eq!(rules_snapshot(self.running.controller).await, before);
    }
    async fn check_retained(&self, old: &Flow) {
        assert_eq!(self.exchange(&old.socket, b"retained", 1).await, old.peer);
        let retained = opens(self.running.address).await;
        let retained_peer = self.exchange(&retained, &self.packet, 2).await;
        assert_ne!(retained_peer, old.peer);
        no_extra_copy(&self.origin).await;
        let unchanged = connections_snapshot(self.running.controller).await;
        assert_eq!(
            association_generations(&unchanged, &old.socket),
            [old.generation]
        );
        assert_eq!(
            association_generations(&unchanged, &retained),
            [old.generation]
        );
        drop(retained);
    }
    async fn commit(&mut self, old: &Flow) -> Flow {
        let new_generation = self.commit_config(old).await;

        let new = opens(self.running.address).await;
        let new_peer = self.exchange(&new, &self.packet, 1).await;
        no_extra_copy(&self.origin).await;
        assert_ne!(old.peer, new_peer);
        Flow {
            socket: new,
            peer: new_peer,
            generation: new_generation,
        }
    }

    async fn commit_config(&mut self, old: &Flow) -> u64 {
        let new_cap = self.packet.len() - 1;

        replace_config(&self.running.path, &self.running.config);
        self.running.proxy.wait_for("Servers ready").await;
        let committed = rules_snapshot(self.running.controller).await;
        let new_generation = rules_generation(&committed);
        assert!(new_generation > old.generation);
        assert_eq!(
            configured_anti_dpi_plans(&committed),
            expected_plan(new_cap)
        );
        new_generation
    }
    async fn check_generations(&self, old: &Flow, new: &Flow) -> SocketAddr {
        assert_eq!(self.exchange(&old.socket, b"still open", 1).await, old.peer);

        let fresh_destination = SocksDestination::Hostname(PROTECTED.into(), 444);
        let old_fresh_peer = exchange_to(
            &old.socket,
            &self.origin,
            fresh_destination,
            &self.packet,
            2,
        )
        .await;
        assert_ne!(old_fresh_peer, old.peer);
        assert_ne!(old_fresh_peer, new.peer);
        no_extra_copy(&self.origin).await;
        self.check_active(old, new).await;
        old_fresh_peer
    }

    async fn check_active(&self, old: &Flow, new: &Flow) {
        let active = connections_snapshot(self.running.controller).await;
        assert_eq!(
            association_generations(&active, &old.socket),
            [old.generation, old.generation]
        );
        assert_eq!(
            association_generations(&active, &new.socket),
            [new.generation]
        );
    }
    async fn close_original(&self, old: Flow, new: &Flow, old_fresh_peer: SocketAddr) {
        let old_peer = old.peer;

        let relay = old.socket.relay_addr();
        drop(old);
        let (_relay_socket, _outbound_socket, _fresh_destination_socket) = tokio::join!(
            bind_after_release(relay),
            bind_after_release(old_peer),
            bind_after_release(old_fresh_peer),
        );
        assert_eq!(self.exchange(&new.socket, b"other flow", 1).await, new.peer);
    }
}

struct RunningProxy {
    proxy: Process,
    _directory: tempfile::TempDir,
    path: std::path::PathBuf,
    config: Value,
    address: SocketAddr,
    controller: SocketAddr,
}
async fn start_reload(old_cap: usize, origin: &UdpSocket) -> RunningProxy {
    let reservations =
        std::array::from_fn::<_, 2, _>(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let [address, controller] = reservations
        .each_ref()
        .map(|socket| socket.local_addr().unwrap());
    let config = reload_config(old_cap, address, controller, origin);
    let (dir, path) = save_reload_config(&config);
    drop(reservations);
    let mut proxy = Process::start(&path, &[]);
    proxy.wait_for("Servers ready").await;
    RunningProxy {
        proxy,
        _directory: dir,
        path,
        config,
        address,
        controller,
    }
}

fn save_reload_config(config: &Value) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    replace_config(&path, config);
    (dir, path)
}
