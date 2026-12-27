use crate::{Process, wireguard_support as config};
use blazecore_test_support::{
    port_helper::PortHelper,
    socks5::{Socks5UdpAssociation, SocksDestination},
    wireguard::EchoTargets,
};
use hickory_resolver::proto::{
    op::{Message, MessageType},
    rr::{RData, Record, rdata::A},
};
use serde_json::json;
use std::{io, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};

struct DnsPeer {
    port: u16,
    queries: mpsc::UnboundedReceiver<String>,
    closed: mpsc::UnboundedReceiver<Vec<String>>,
    task: tokio_util::task::AbortOnDropHandle<()>,
}

async fn serve_dns_connection(
    mut stream: TcpStream,
    queries: mpsc::UnboundedSender<String>,
    closed: mpsc::UnboundedSender<Vec<String>>,
) {
    let mut names = Vec::new();
    while let Ok(length) = stream.read_u16().await {
        let mut bytes = vec![0; length as usize];
        if stream.read_exact(&mut bytes).await.is_err() {
            break;
        }
        let bytes = answer(bytes, &queries, &mut names);
        if stream.write_u16(bytes.len() as u16).await.is_err()
            || stream.write_all(&bytes).await.is_err()
        {
            break;
        }
    }
    let _ = closed.send(names);
}

impl DnsPeer {
    async fn start() -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let (query_tx, query_rx) = mpsc::unbounded_channel();
        let (closed_tx, closed_rx) = mpsc::unbounded_channel();
        let task = tokio::spawn(serve(listener, query_tx, closed_tx));
        Ok(Self {
            port,
            queries: query_rx,
            closed: closed_rx,
            task: tokio_util::task::AbortOnDropHandle::new(task),
        })
    }

    async fn wait_closed(&mut self, query: &str) -> io::Result<()> {
        timeout(Duration::from_secs(5), async {
            loop {
                let names = self.closed.recv().await.expect("DNS responder stopped");
                if names.iter().any(|name| name == query) {
                    break;
                }
            }
        })
        .await?;
        Ok(())
    }
}

#[tokio::test]
async fn wireguard_dns_reload_uses_the_new_resolver_and_outages_never_bypass_the_tunnel()
-> io::Result<()> {
    timeout(Duration::from_secs(60), exercise()).await?
}

async fn serve(
    listener: tokio::net::TcpListener,
    query_tx: mpsc::UnboundedSender<String>,
    closed_tx: mpsc::UnboundedSender<Vec<String>>,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _accepted = listener.accept() => {
                let (stream, _) = _accepted.unwrap();
                connections.spawn(serve_dns_connection(
                    stream,
                    query_tx.clone(),
                    closed_tx.clone(),
                ));
            }
            _result = connections.join_next(), if !connections.is_empty() => {
                _result.unwrap().unwrap();
            }
        }
    }
}

async fn exercise() -> io::Result<()> {
    let mut old_dns = DnsPeer::start().await?;
    let mut new_dns = DnsPeer::start().await?;
    let forbidden_tcp = TcpListener::bind(("::1", new_dns.port)).await?;
    let forbidden_udp = UdpSocket::bind(("::1", new_dns.port)).await?;
    let mut tunnel = Tunnel::start(old_dns.port).await?;
    tunnel.before(&mut old_dns).await?;
    let association = tunnel.change(&mut new_dns).await?;
    interrupt_tunnel(&mut tunnel, &mut old_dns, &mut new_dns).await?;
    tunnel
        .outage(&association, &forbidden_tcp, &forbidden_udp)
        .await;
    tunnel.restore(&mut new_dns).await?;
    assert!(!old_dns.task.is_finished());
    assert!(!new_dns.task.is_finished());
    Ok(())
}

fn answer(
    bytes: Vec<u8>,
    queries: &mpsc::UnboundedSender<String>,
    names: &mut Vec<String>,
) -> Vec<u8> {
    let mut message = Message::from_vec(&bytes).unwrap();
    let name = message.queries[0].name().to_string();
    queries.send(name.clone()).unwrap();
    names.push(name);
    message.metadata.message_type = MessageType::Response;
    message.add_answer(Record::from_rdata(
        message.queries[0].name().clone(),
        0,
        RData::A(A::new(198, 18, 0, 1)),
    ));
    message.to_vec().unwrap()
}

fn write_server(server_path: &std::path::Path, port: u16) -> io::Result<()> {
    let mut server_config = config::server(port);
    server_config["rules"].as_array_mut().unwrap().insert(
        0,
        json!({
            "masks": "::1/128",
            "action": "allow",
            "override_address": "127.0.0.1:0",
        }),
    );
    std::fs::write(
        server_path,
        blazecore_test_support::config::to_string(&json!([server_config])).unwrap(),
    )?;
    Ok(())
}
fn client_config(port: u16, entry: u16, dns_port: u16) -> serde_json::Value {
    let mut socks = config::socks(entry);
    socks["dns"] = json!({"servers": "tunneled"});
    json!([
        config::client(port),
        socks,
        {
            "dns_group": "tunneled",
            "dns_servers": [{
                "url": format!("tcp://[::1]:{dns_port}"),
                "ip_strategy": "ipv4_only",
                "timeout_secs": 1,
                "connect_timeout_secs": 1,
                "attempts": 1,
                "client_chain": "wg",
            }],
        },
    ])
}
fn write_client(path: &std::path::Path, port: u16, entry: u16, dns_port: u16) -> io::Result<()> {
    std::fs::write(
        path,
        blazecore_test_support::config::to_string(&client_config(port, entry, dns_port)).unwrap(),
    )
}

struct Tunnel {
    server: Process,
    client: Process,
    echo: EchoTargets,
    setup: Setup,
}
struct Setup {
    server_path: std::path::PathBuf,
    client_path: std::path::PathBuf,
    port: u16,
    entry: u16,
    _ports: PortHelper,
    _directory: tempfile::TempDir,
}
impl Tunnel {
    async fn start(dns_port: u16) -> io::Result<Self> {
        let setup = Self::prepare(dns_port)?;
        let mut server = Process::start(&setup.server_path, &["--no-reload"]);
        let mut client = Process::start(&setup.client_path, &["--no-reload"]);
        server.wait_for("Servers ready").await;
        client.wait_for("Servers ready").await;
        let echo = EchoTargets::new(false).await?;
        Ok(Self {
            server,
            client,
            echo,
            setup,
        })
    }

    fn prepare(dns_port: u16) -> io::Result<Setup> {
        let reservation = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let port = reservation.local_addr()?.port();
        let mut ports = PortHelper::new();
        let (_, entry) = ports.get_localhost_listener_port();
        let directory = tempfile::tempdir()?;
        let server_path = directory.path().join("server.json");
        let client_path = directory.path().join("client.json");
        write_server(&server_path, port)?;
        write_client(&client_path, port, entry, dns_port)?;
        drop(reservation);
        Ok(Setup {
            port,
            entry,
            _ports: ports,
            _directory: directory,
            server_path,
            client_path,
        })
    }
    async fn check_lookup(
        &self,
        association: &Socks5UdpAssociation,
        dns: &mut DnsPeer,
        hostname: &str,
        payload: &[u8],
    ) -> io::Result<()> {
        let response = association
            .send_to_hostname(hostname, self.echo.udp().port(), payload)
            .await?;
        assert_eq!(response, payload);
        assert_eq!(dns.queries.recv().await.unwrap(), format!("{hostname}."));
        Ok(())
    }

    async fn before(&self, old_dns: &mut DnsPeer) -> io::Result<()> {
        let association = Socks5UdpAssociation::connect("127.0.0.1", self.setup.entry).await?;
        self.check_lookup(&association, old_dns, "before.wireguard.test", b"before")
            .await?;
        drop(association);
        Ok(())
    }
    async fn change(&mut self, new_dns: &mut DnsPeer) -> io::Result<Socks5UdpAssociation> {
        write_client(
            &self.setup.client_path,
            self.setup.port,
            self.setup.entry,
            new_dns.port,
        )?;
        self.client.signal(libc::SIGHUP);
        self.client.wait_for("Servers ready").await;
        let association = Socks5UdpAssociation::connect("127.0.0.1", self.setup.entry).await?;
        self.check_lookup(&association, new_dns, "after.wireguard.test", b"after")
            .await?;
        Ok(association)
    }
    async fn outage(
        &self,
        association: &Socks5UdpAssociation,
        forbidden_tcp: &TcpListener,
        forbidden_udp: &UdpSocket,
    ) {
        let denied = association.send_to_with_timeout(
            SocksDestination::Hostname("outage.wireguard.test".into(), self.echo.udp().port()),
            b"no bypass",
            Duration::from_secs(3),
        );
        let mut bytes = [0; 2048];
        tokio::select! {
            _reply = denied => assert_eq!(_reply.unwrap_err().kind(), io::ErrorKind::TimedOut),
            _ = forbidden_tcp.accept() => panic!("DNS connected directly instead of using WireGuard"),
            _ = forbidden_udp.recv_from(&mut bytes) => panic!("DNS fell back to direct UDP"),
        }
        assert!(
            timeout(Duration::from_millis(100), forbidden_tcp.accept())
                .await
                .is_err()
        );
    }
    async fn restore(&mut self, new_dns: &mut DnsPeer) -> io::Result<()> {
        self.server = Process::start(&self.setup.server_path, &["--no-reload"]);
        self.server.wait_for("Servers ready").await;
        self.client.signal(libc::SIGHUP);
        self.client.wait_for("Servers ready").await;
        let association = Socks5UdpAssociation::connect("127.0.0.1", self.setup.entry).await?;
        self.check_lookup(
            &association,
            new_dns,
            "restored.wireguard.test",
            b"restored",
        )
        .await?;
        self.stop(new_dns).await
    }

    async fn stop(&mut self, new_dns: &mut DnsPeer) -> io::Result<()> {
        self.client.signal(libc::SIGTERM);
        assert!(self.client.exit().await.success());
        self.server.signal(libc::SIGTERM);
        assert!(self.server.exit().await.success());
        new_dns.wait_closed("restored.wireguard.test.").await?;
        Ok(())
    }
}

async fn interrupt_tunnel(
    tunnel: &mut Tunnel,
    old_dns: &mut DnsPeer,
    new_dns: &mut DnsPeer,
) -> io::Result<()> {
    tunnel.server.signal(libc::SIGTERM);
    assert!(tunnel.server.exit().await.success());
    old_dns.wait_closed("before.wireguard.test.").await?;
    new_dns.wait_closed("after.wireguard.test.").await?;
    Ok(())
}
