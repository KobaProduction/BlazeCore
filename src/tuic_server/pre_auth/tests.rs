use super::*;
use tokio::time::{Duration, timeout};

const UUID: [u8; 16] = [9; 16];
const PASSWORD: &str = "pre-auth";

async fn collect_fixture(
    connection: &quinn::Connection,
    settings: Settings,
    budget: Arc<Budget>,
    readers: Arc<Mutex<Readers>>,
) -> io::Result<Pending> {
    let resources = crate::resources::test_support::new_scope(GlobalLimits::default());
    super::collect(
        connection,
        |credentials| {
            super::super::verify_exporter(connection, &UUID, PASSWORD.as_bytes(), credentials)?;
            Ok(None)
        },
        settings,
        Staging {
            budget,
            readers,
            resources,
        },
    )
    .await
    .map(|(pending, _)| pending)
}

fn read_bi_fixture(
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    peer: std::net::SocketAddr,
    budget: Arc<Budget>,
) -> impl Future<Output = io::Result<Option<BufferedBi>>> {
    let resources = crate::resources::test_support::new_scope(GlobalLimits::default());
    let staging = Staging {
        budget,
        resources,
        readers: Arc::default(),
    };
    read_bi(
        BufferedBi::new(send, recv, peer),
        staging,
        CancellationToken::new(),
    )
}
async fn pair(
    limits: GlobalLimits,
) -> (
    quinn::Connection,
    quinn::Connection,
    (quinn::Endpoint, quinn::Endpoint),
) {
    let (server, client) = crate::quic_endpoint::test_endpoints_with_config(|config| {
        super::super::configure_transport(config, limits);
    });
    let (client_conn, server_conn) = tokio::join!(
        client
            .connect(server.local_addr().unwrap(), "localhost")
            .unwrap(),
        async { server.accept().await.unwrap().await },
    );
    (client_conn.unwrap(), server_conn.unwrap(), (server, client))
}

async fn send_auth(client: &quinn::Connection) {
    let mut auth = [0; 50];
    auth[..2].copy_from_slice(&[5, COMMAND_TYPE_AUTHENTICATE]);
    auth[2..18].copy_from_slice(&UUID);
    client
        .export_keying_material(&mut auth[18..], &UUID, PASSWORD.as_bytes())
        .unwrap();
    let mut stream = client.open_uni().await.unwrap();
    stream.write_all(&auth).await.unwrap();
}

fn spawn_collect(
    server: quinn::Connection,
    settings: Settings,
    budget: &Arc<Budget>,
    readers: Arc<Mutex<Readers>>,
) -> tokio::task::JoinHandle<io::Result<Pending>> {
    let budget = budget.clone();
    tokio::spawn(async move { collect_fixture(&server, settings, budget, readers).await })
}

#[test]
fn length_scanner_bounds_every_partial_address_prefix() {
    for payload in [0u16, 65535] {
        for address in [vec![0, 0], vec![0, 255], vec![1], vec![2], vec![0xff]] {
            scan_prefix(payload, &address);
        }
    }
    assert_eq!(command_len(&[5, 0]).unwrap(), Some(50));
    assert_eq!(command_len(&[5, 3]).unwrap(), Some(4));
    for invalid in [&[4, 0][..], &[5, 1], &[5, 2, 0, 0, 0, 0, 0, 0, 0, 0, 3]] {
        assert!(command_len(invalid).is_err());
    }
}
fn scan_prefix(payload: u16, address: &[u8]) {
    let mut prefix = vec![5, COMMAND_TYPE_PACKET, 0, 1, 0, 1, 1, 0];
    prefix.extend_from_slice(&payload.to_be_bytes());
    prefix.extend_from_slice(address);
    for end in 0..prefix.len() {
        assert_eq!(command_len(&prefix[..end]).unwrap(), None);
    }
    let expected_header = match *address {
        [0, length] => 14 + length as usize,
        [1] => 17,
        [2] => 29,
        [0xff] => 11,
        _ => unreachable!(),
    };
    assert_eq!(
        command_len(&prefix).unwrap(),
        Some(expected_header + payload as usize)
    );
}
#[tokio::test]
async fn stalled_readers_have_linear_polling_cost() {
    timeout(Duration::from_secs(10), async {
        let small = poll_count(64).await;
        let large = poll_count(128).await;
        assert!(large <= 2 * small + 16);
    })
    .await
    .unwrap();
}
async fn poll_count(count: usize) -> usize {
    let limits = GlobalLimits::default();
    let settings = Settings::new(limits);
    let (client, server, _endpoints) = pair(limits).await;
    let readers = Arc::new(Mutex::new(Readers::default()));
    let budget = Arc::new(Budget::new(Some(settings.bytes)));
    let task = spawn_collect(server, settings, &budget, readers.clone());
    let _streams = stall(count, &client, &readers).await;
    send_auth(&client).await;
    let pending = task.await.unwrap().unwrap();
    assert_eq!(pending.uni.len(), count);
    let polls = readers.lock().polls;
    assert!(polls <= count * 4 + 16, "{polls} polls for {count} readers");
    drop(pending);
    assert_eq!(budget.snapshot().active, 0);
    client.close(0u32.into(), b"done");
    polls
}
async fn stall(
    count: usize,
    client: &quinn::Connection,
    readers: &Mutex<Readers>,
) -> Vec<quinn::SendStream> {
    let mut streams = Vec::new();
    for index in 0..count {
        let mut stream = client.open_uni().await.unwrap();
        stream.write_all(&[5]).await.unwrap();
        streams.push(stream);
        while readers.lock().accepted != index + 1 {
            tokio::task::yield_now().await;
        }
    }
    streams
}
fn small_window() -> GlobalLimits {
    GlobalLimits {
        quic_receive_window: 65536,
        quic_stream_window: 16384,
        ..Default::default()
    }
}
#[tokio::test]
async fn staging_budget_drops_excess_and_releases_retained_allocations() {
    timeout(Duration::from_secs(5), budget_case())
        .await
        .unwrap();
}
async fn budget_case() {
    let limits = small_window();
    let settings = Settings::new(limits);
    let (client, server, _endpoints) = pair(limits).await;
    let budget = Arc::new(Budget::new(Some(settings.bytes)));
    let task = spawn_collect(server, settings, &budget, Arc::default());
    let packet = fill(&client).await;
    assert_eq!(budget.snapshot().active, packet.len());
    assert!(budget.snapshot().peak <= settings.bytes);
    assert!(budget.snapshot().rejected > 0);
    send_auth(&client).await;
    let mut pending = task.await.unwrap().unwrap();
    assert_eq!(pending.uni.len(), 1);
    check_packet(pending.uni.pop().unwrap().await.unwrap(), packet, &budget);
    client.close(0u32.into(), b"done");
}
async fn fill(client: &quinn::Connection) -> Vec<u8> {
    let mut packet = vec![5, 2, 0, 1, 0, 1, 1, 0];
    packet.extend_from_slice(&40000u16.to_be_bytes());
    packet.extend_from_slice(&[1, 127, 0, 0, 1, 0, 53]);
    packet.resize(40017, 42);
    for _ in 0..2 {
        let mut stream = client.open_uni().await.unwrap();
        let _ = stream.write_all(&packet).await;
        assert_eq!(stream.stopped().await.unwrap(), Some(0u32.into()));
    }
    packet
}
fn check_packet(command: Option<UniCommand>, packet: Vec<u8>, budget: &Budget) {
    let Some(UniCommand::Data(data)) = command else {
        panic!("expected packet")
    };
    assert_eq!(data, packet);
    assert_eq!(budget.snapshot().active, packet.len());
    drop(data);
    assert_eq!(budget.snapshot().active, 0);
}
#[tokio::test]
async fn tiny_tcp_reads_share_capacity_charged_buffers() {
    timeout(Duration::from_secs(5), tiny_reads()).await.unwrap();
}
async fn tiny_reads() {
    let (client, server, _endpoints) = pair(GlobalLimits::default()).await;
    let budget = Arc::new(Budget::new(Some(65804)));
    let task = tokio::spawn(accept(server, budget.clone()));
    let (mut send, _recv) = client.open_bi().await.unwrap();
    for _ in 0..128 {
        send.write_all(&[42]).await.unwrap();
        tokio::task::yield_now().await;
    }
    send.finish().unwrap();
    let buffered = task.await.unwrap().unwrap().unwrap();
    assert_eq!(buffered.prefix.len(), 1);
    assert_eq!(budget.snapshot().active, 4096);
    let mut stream = buffered.into_stream();
    let mut data = Vec::new();
    stream.read_to_end(&mut data).await.unwrap();
    assert_eq!(data, vec![42; 128]);
    assert_eq!(budget.snapshot().active, 0);
    client.close(0u32.into(), b"done");
}
async fn accept(server: quinn::Connection, budget: Arc<Budget>) -> io::Result<Option<BufferedBi>> {
    let (send, recv) = server.accept_bi().await.unwrap();
    read_bi_fixture(send, recv, server.remote_address(), budget).await
}
#[tokio::test]
async fn cancelling_unpolled_tcp_readers_resets_both_directions() {
    timeout(Duration::from_secs(5), reset()).await.unwrap();
}
async fn reset() {
    let (client, server, _endpoints) = pair(GlobalLimits::default()).await;
    let (mut send, mut recv) = client.open_bi().await.unwrap();
    send.write_all(&[5]).await.unwrap();
    let (server_send, server_recv) = server.accept_bi().await.unwrap();
    let budget = Arc::new(Budget::new(Some(65804)));
    let peer = server.remote_address();
    let reader = read_bi_fixture(server_send, server_recv, peer, budget.clone());
    drop(reader);
    assert!(matches!(
        recv.read_chunk(1, true).await,
        Err(quinn::ReadError::Reset(_))
    ));
    assert_eq!(send.stopped().await.unwrap(), Some(0u32.into()));
    assert_eq!(budget.snapshot().active, 0);
    client.close(0u32.into(), b"done");
}
#[tokio::test]
async fn authentication_hands_off_a_partially_read_body_without_loss() {
    timeout(Duration::from_secs(5), partial()).await.unwrap();
}
async fn partial() {
    let limits = GlobalLimits::default();
    let settings = Settings::new(limits);
    let (client, server, _endpoints) = pair(limits).await;
    let budget = Arc::new(Budget::new(Some(settings.bytes)));
    let task = spawn_collect(server, settings, &budget, Arc::default());
    let packet = partial_packet();
    let mut stream = stage(&client, &budget, &packet[..139]).await;
    send_auth(&client).await;
    let mut pending = task.await.unwrap().unwrap();
    assert_eq!(pending.uni.len(), 1);
    let reader = tokio::spawn(pending.uni.pop().unwrap());
    stream.write_all(&packet[139..]).await.unwrap();
    check_packet(reader.await.unwrap().unwrap(), packet, &budget);
    client.close(0u32.into(), b"done");
}
fn partial_packet() -> Vec<u8> {
    let mut packet = vec![5, 2, 0, 1, 0, 1, 1, 0, 64, 0, 0xff];
    packet.extend((0..16384).map(|index| (index % 251) as u8));
    packet
}
async fn stage(client: &quinn::Connection, budget: &Budget, bytes: &[u8]) -> quinn::SendStream {
    let mut stream = client.open_uni().await.unwrap();
    stream.write_all(bytes).await.unwrap();
    while budget.snapshot().active == 0 {
        tokio::task::yield_now().await;
    }
    stream
}
#[tokio::test]
async fn cancelling_partial_bodies_releases_staging_memory() {
    timeout(Duration::from_secs(5), cancel()).await.unwrap();
}
async fn cancel() {
    let limits = GlobalLimits::default();
    let settings = Settings::new(limits);
    let (client, server, _endpoints) = pair(limits).await;
    let budget = Arc::new(Budget::new(Some(settings.bytes)));
    let task = spawn_collect(server, settings, &budget, Arc::default());
    let _stream = stage(&client, &budget, &[5, 2, 0, 1, 0, 1, 1, 0, 255, 255, 0xff]).await;
    assert_eq!(budget.snapshot().active, 65546);
    task.abort();
    assert!(matches!(task.await, Err(error) if error.is_cancelled()));
    assert_eq!(budget.snapshot().active, 0);
    client.close(0u32.into(), b"done");
}
