use super::*;
#[derive(Clone, Copy)]
struct FixedClock(u64);

impl NtpTimestampGenerator for FixedClock {
    fn init(&mut self) {}

    fn timestamp_sec(&self) -> u64 {
        self.0
    }

    fn timestamp_subsec_micros(&self) -> u32 {
        0
    }
}

const START: u64 = 1_800_000_000;
const NTP_EPOCH_OFFSET: u64 = 2_208_988_800;
const ONE_WAY_DELAY: u64 = 1;
const PROCESSING_DELAY: u64 = 3;
const ELAPSED: u64 = ONE_WAY_DELAY * 2 + PROCESSING_DELAY;

pub(super) async fn processing_delay() {
    // Use actual UDP packets with fixed timestamps so wall-clock adjustments
    // cannot interfere with checking how processing time affects the sample.
    tokio::time::timeout(Duration::from_secs(3), async {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = server.local_addr().unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.connect(peer).await.unwrap();
        let client = Socket { socket, peer };

        for seconds in [600, -600] {
            exchange_sample(peer, &client, &server, seconds).await;
        }
    })
    .await
    .expect("timed out exchanging the NTP test packets");
}
async fn exchange_sample(peer: SocketAddr, client: &Socket, server: &UdpSocket, seconds: i64) {
    let sent = sntpc::sntp_send_request(peer, client, NtpContext::new(FixedClock(START)))
        .await
        .unwrap();
    respond(server, seconds).await;
    let result = sntpc::sntp_process_response(
        peer,
        client,
        NtpContext::new(FixedClock(START + ELAPSED)),
        sent,
    )
    .await
    .unwrap();
    assert_eq!(result.offset(), seconds * 1_000_000);
    assert_eq!(result.roundtrip(), ONE_WAY_DELAY * 2 * 1_000_000);
}
async fn respond(server: &UdpSocket, seconds: i64) {
    let mut request = [0; 48];
    let (count, address) = server.recv_from(&mut request).await.unwrap();
    assert_eq!(count, request.len());

    let receive = (START + NTP_EPOCH_OFFSET + ONE_WAY_DELAY)
        .checked_add_signed(seconds)
        .unwrap();
    let transmit = receive + PROCESSING_DELAY;
    let mut response = [0; 48];
    response[0] = 0x24;
    response[1] = 1;
    response[24..32].copy_from_slice(&request[40..48]);
    response[32..40].copy_from_slice(&(receive << 32).to_be_bytes());
    response[40..48].copy_from_slice(&(transmit << 32).to_be_bytes());
    server.send_to(&response, address).await.unwrap();
}
