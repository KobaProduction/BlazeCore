use super::*;
pub(super) async fn resolved_integration(udp_limit: usize, redirect: bool) -> io::Result<()> {
    let resources = crate::resources::test_support::new_scope(Default::default());

    let (config, spec) = resolved_config(redirect, udp_limit)?;
    let mut session = Session::prepare(spec, &resources).await?;
    session.prepare_network().await?;
    let ingress = session.ingress().unwrap();
    let clients = ingress::TestClients::new(Arc::new(Answer), &resources);
    let mut tasks = Vec::new();
    let admission = Ingress::tcp_admission(&config);
    ingress
        .start(&config, clients, admission, &mut tasks)
        .await?;
    session.activate().await?;
    let _response_socket = check_resolved_replies(udp_limit, redirect).await?;
    check_external_resolved_domain(&mut session).await?;
    session.deactivate().await?;
    stop_fixture_tasks(&mut tasks).await;
    session.close().await?;
    assert_no_owned_firewall()
}

use hickory_resolver::proto::{
    op::Query,
    rr::{Name, RecordType},
};
async fn check_resolved_replies(
    udp_limit: usize,
    redirect: bool,
) -> io::Result<tokio::net::UdpSocket> {
    let mut query = Message::query();
    query.metadata.recursion_desired = true;
    query.add_query(Query::query(
        Name::from_ascii(format!("managed{udp_limit}-{redirect}.example.")).unwrap(),
        RecordType::A,
    ));
    let socket = check_udp(&query).await?;
    if udp_limit == 2 {
        query.queries[0] = Query::query(
            Name::from_ascii(format!("tcp{udp_limit}-{redirect}.example.")).unwrap(),
            RecordType::A,
        );
        check_resolved_tcp_reply(query).await?;
    }
    Ok(socket)
}

async fn check_resolved_tcp_reply(query: hickory_resolver::proto::op::Message) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let query = query.to_vec().map_err(io::Error::other)?;
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut tcp = tokio::net::TcpStream::connect("127.0.0.53:53").await?;
        tcp.write_u16(query.len() as u16).await?;
        tcp.write_all(&query).await?;
        let length = tcp.read_u16().await? as usize;
        let mut bytes = vec![0; length];
        tcp.read_exact(&mut bytes).await?;
        let reply = Message::from_vec(&bytes).map_err(io::Error::other)?;
        check_addresses(&reply, LARGE_ANSWER);
        Ok::<_, io::Error>(())
    })
    .await?
}

async fn check_external_resolved_domain(session: &mut Session) -> io::Result<()> {
    let index = session.record.ifindex.unwrap();
    set_link_domains(index)?;
    let changed = resolved_link_settings(index)?;
    assert_eq!(
        changed["Domains"]["data"],
        json!([["external.example", true]])
    );
    session.reconcile().await?;
    assert_eq!(resolved_link_settings(index)?, changed);
    Ok(())
}

pub(super) async fn orphan_helper_recovery() -> io::Result<()> {
    let mut child = tokio::process::Command::new(std::env::current_exe()?)
        .env("BLAZECORE_ORPHAN_HELPER", "1")
        .args(KERNEL_TEST_ARGS)
        .kill_on_drop(true)
        .spawn()?;
    let pid = wait_pid().await?;
    child.kill().await?;
    child.wait().await?;
    assert!(
        cleanup().await.is_err(),
        "recovery raced a surviving helper"
    );
    assert_eq!(unsafe { libc::kill(pid, libc::SIGCONT) }, 0);
    wait_journal().await?;
    cleanup().await?;
    assert!(Journal::lock()?.load()?.is_none());
    assert_no_owned_firewall()?;
    Ok(())
}

use hickory_resolver::proto::{
    op::Message,
    rr::{RData, Record, rdata},
};
#[derive(Debug)]
struct Answer;
impl crate::resolver::Resolver for Answer {
    fn resolve_location(&self, _: &crate::address::NetLocation) -> crate::resolver::ResolveFuture {
        Box::pin(async { Err(io::Error::other("unexpected hostname bootstrap")) })
    }
    fn exchange(&self, request: Vec<u8>) -> crate::resolver::DnsExchangeFuture {
        Box::pin(async move {
            let mut reply = Message::from_vec(&request)
                .map_err(io::Error::other)?
                .into_response();
            let name = reply.queries[0].name().clone();
            let count = if name.to_ascii().starts_with("tcp") {
                LARGE_ANSWER
            } else {
                1
            };
            for ip in addresses(count) {
                let data = RData::A(rdata::A(ip));
                reply.add_answer(Record::from_rdata(name.clone(), 60, data));
            }
            reply.to_vec().map_err(io::Error::other)
        })
    }
}
// Even with DNS name compression, 128 distinct A records occupy at least 2 KiB.
// The intercepted UDP leg must truncate so resolved retries over TCP.
const LARGE_ANSWER: u8 = 128;

fn addresses(count: u8) -> impl Iterator<Item = std::net::Ipv4Addr> {
    (1..=count).map(|id| std::net::Ipv4Addr::new(203, 0, 113, id))
}

fn check_addresses(reply: &Message, count: u8) {
    assert_eq!(
        reply.metadata.response_code,
        hickory_resolver::proto::op::ResponseCode::NoError
    );
    assert!(!reply.metadata.truncation, "{reply:?}");
    assert_eq!(reply.answers.len(), usize::from(count), "{reply:?}");
    let mut actual: Vec<_> = reply
        .answers
        .iter()
        .map(|record| {
            let RData::A(ip) = &record.data else {
                panic!("unexpected DNS answer: {record:?}")
            };
            ip.0
        })
        .collect();
    // systemd-resolved can reorder an RRset.
    actual.sort_unstable();
    assert!(actual.into_iter().eq(addresses(count)), "{reply:?}");
}

fn resolved_config(
    redirect: bool,
    udp_limit: usize,
) -> io::Result<(crate::config::ResolvedTunConfig, Spec)> {
    let mut config = configuration(redirect);
    config.dns_hijack = Some(true);
    config.auto_dns = Some(true);
    if udp_limit == 1 {
        config.route_address = vec!["198.51.100.0/24".parse().unwrap()];
    }
    config.route_exclude_address = vec!["10.0.0.0/8".parse().unwrap(), "fc00::/7".parse().unwrap()];
    config.resource_limits.max_udp_destinations = Some(udp_limit);
    config.resource_limits.max_tcp_connections = Some(1);
    validated_configuration(config)
}
async fn check_udp(query: &Message) -> io::Result<tokio::net::UdpSocket> {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    socket
        .send_to(&query.to_vec().unwrap(), "127.0.0.53:53")
        .await?;
    let mut bytes = [0; 4096];
    let (length, _) =
        tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut bytes)).await??;
    let reply = Message::from_vec(&bytes[..length]).map_err(io::Error::other)?;
    check_addresses(&reply, 1);
    Ok(socket)
}
fn set_link_domains(index: u32) -> io::Result<()> {
    run(
        "busctl",
        &[
            "--system",
            "call",
            "org.freedesktop.resolve1",
            "/org/freedesktop/resolve1",
            "org.freedesktop.resolve1.Manager",
            "SetLinkDomains",
            "ia(sb)",
            &index.to_string(),
            "1",
            "external.example",
            "true",
        ],
    )?;
    Ok(())
}
async fn wait_pid() -> io::Result<i32> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(pid) = std::fs::read_to_string("/run/helper.pid")
                && let Ok(pid) = pid.trim().parse::<i32>()
            {
                break pid;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(io::Error::other)
}
async fn wait_journal() -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(journal) = Journal::lock() {
                let record = journal.load().unwrap().unwrap();
                run("nft", &["list", "table", "inet", &record.table()]).unwrap();
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    Ok(())
}
