use crate::wireguard_support as config;
#[cfg(all(unix, feature = "wireguard"))]
use blazecore_test_support::socks5::SocksDestination;
use blazecore_test_support::test_fixture::vless_protocol;
use blazecore_test_support::{
    port_helper::PortHelper,
    test_fixture::{ProcessGuard, start_blazecore_server},
};
use serde_json::{Value, json};
#[cfg(all(unix, feature = "wireguard"))]
use std::time::Duration;
use std::{io, net::SocketAddr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub type Process = (ProcessGuard, tempfile::NamedTempFile);

pub fn start(configs: &Value) -> io::Result<Process> {
    start_blazecore_server(&serde_json::to_string(configs).unwrap())
}

pub fn target(ipv6: bool, port: u16) -> SocketAddr {
    SocketAddr::new(
        if ipv6 { "fd88::1" } else { "198.18.0.1" }.parse().unwrap(),
        port,
    )
}

pub struct Pair {
    pub entry: u16,
    _processes: [Process; 2],
}

impl Pair {
    fn running(entry: u16, client: Process, server: Process) -> Self {
        Self {
            entry,
            _processes: [client, server],
        }
    }
    pub async fn start(
        detour: bool,
        configure: impl FnOnce(&mut Value, &mut Value),
    ) -> io::Result<Self> {
        let reservation = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let port = reservation.local_addr()?.port();
        let mut ports = PortHelper::new();
        let (_, entry) = ports.get_localhost_listener_port();
        let (mut server, mut client, socks) = loopback_configs(port, entry);
        let mut servers = Vec::new();
        if detour {
            configure_detour(&mut ports, &mut client, port, &mut servers);
        }
        configure(&mut server, &mut client);
        servers.push(server);
        drop(reservation);
        let server = start(&json!(servers))?;
        let client = start(&json!([client, socks]))?;
        ports.wait_for_all_ports().await?;
        Ok(Self::running(entry, client, server))
    }

    #[cfg(target_os = "linux")]
    pub fn child_pids(&self) -> [u32; 2] {
        self._processes.each_ref().map(|(process, _)| process.id())
    }

    #[cfg(windows)]
    pub fn children(&self) -> [&std::process::Child; 2] {
        self._processes
            .each_ref()
            .map(|(process, _)| process.child())
    }
}

pub async fn exchange(stream: &mut tokio::net::TcpStream, bytes: &[u8]) -> io::Result<()> {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        stream.write_all(bytes).await?;
        let mut reply = vec![0; bytes.len()];
        stream.read_exact(&mut reply).await?;
        assert_eq!(reply, bytes);
        io::Result::Ok(())
    })
    .await?
}

// Bounded WireGuard queues may drop datagrams under load or during a handshake.
#[cfg(all(unix, feature = "wireguard"))]
pub async fn udp_echo(
    association: &blazecore_test_support::socks5::Socks5UdpAssociation,
    destination: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    tokio::time::timeout(
        Duration::from_secs(10),
        retry_udp(association, destination, payload),
    )
    .await?
}

fn configure_detour(
    ports: &mut PortHelper,
    client: &mut Value,
    port: u16,
    servers: &mut Vec<Value>,
) {
    let (_, outer) = ports.get_localhost_listener_port();
    let protocol = vless_protocol();
    client["client_chains"][0]["address"] = json!(format!("192.0.2.200:{port}"));
    client["client_chains"][0]["protocol"]["peer_client_chain"] = json!([{
        "address": format!("127.0.0.1:{outer}"), "protocol": protocol,
    }]);
    servers.push(json!({
                "address": format!("127.0.0.1:{outer}"), "protocol": protocol,
                "rules": [{"masks": "192.0.2.200/32", "action": "allow", "override_address": "127.0.0.1:0"}],
            }));
}

#[cfg(all(unix, feature = "wireguard"))]
async fn retry_udp(
    association: &blazecore_test_support::socks5::Socks5UdpAssociation,
    destination: SocketAddr,
    payload: &[u8],
) -> io::Result<()> {
    loop {
        match association
            .send_to_with_timeout(
                SocksDestination::Ip(destination),
                payload,
                Duration::from_millis(250),
            )
            .await
        {
            Ok(reply) => {
                assert_eq!(reply, payload);
                return Ok(());
            }
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            Err(error) => return Err(error),
        }
    }
}

fn loopback_configs(port: u16, entry: u16) -> (Value, Value, Value) {
    let mut server = config::server(port);
    server["address"] = json!(format!("127.0.0.1:{port}"));
    let client = config::client(port);
    let mut socks = config::socks(entry);
    socks["address"] = json!(format!("127.0.0.1:{entry}"));
    (server, client, socks)
}
