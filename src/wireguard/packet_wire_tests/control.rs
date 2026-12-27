use super::*;
fn validate_control(packet: &[u8], source: &str, destination: &str, kind: u8, code: u8) -> usize {
    let header = if packet[0] >> 4 == 4 {
        validate_v4(packet, source, destination)
    } else {
        validate_v6(packet, source, destination)
    };
    assert_eq!(&packet[header..header + 2], &[kind, code]);
    header
}

fn validate_v4(packet: &[u8], source: &str, destination: &str) -> usize {
    assert_eq!(
        &packet[12..16],
        &source.parse::<Ipv4Addr>().unwrap().octets()
    );
    assert_eq!(
        &packet[16..20],
        &destination.parse::<Ipv4Addr>().unwrap().octets()
    );
    assert_eq!(reference_checksum(&packet[..20]), 0);
    assert_eq!(reference_checksum(&packet[20..]), 0);
    20
}
fn validate_v6(packet: &[u8], source: &str, destination: &str) -> usize {
    assert_eq!(
        &packet[8..24],
        &source.parse::<Ipv6Addr>().unwrap().octets()
    );
    assert_eq!(
        &packet[24..40],
        &destination.parse::<Ipv6Addr>().unwrap().octets()
    );
    let mut pseudo = packet[8..40].to_vec();
    pseudo.extend_from_slice(&((packet.len() - 40) as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    pseudo.extend_from_slice(&packet[40..]);
    assert_eq!(reference_checksum(&pseudo), 0);
    40
}
pub(super) async fn router_control_scenario(fixture: &mut Fixture) {
    // Earlier no-route negatives may have generated bounded unreachable errors.
    while fixture.peers[A].receive(QUIET).await.is_some() {}
    expired_ipv4(fixture).await;
    expired_hop_scenario(fixture).await;
    refragment_scenario(fixture).await;
    pmtu_scenario(fixture).await;
}

async fn refragment_scenario(fixture: &mut Fixture) {
    let body: Vec<_> = (0..1368).map(|offset| offset as u8).collect();
    let packet = ipv4("10.10.0.7", "198.51.100.9", 253, 0, &body);
    fixture.peers[A].send(&packet).await;
    let fragments = receive_fragments(fixture).await;
    assert_fragments(&packet, &fragments, &body);
}
async fn receive_fragments(fixture: &mut Fixture) -> Vec<Vec<u8>> {
    let mut fragments = Vec::new();
    for _ in 0..2 {
        fragments.push(
            fixture.peers[UPSTREAM]
                .receive(DELIVERY)
                .await
                .expect("IPv4 refragment did not reach encrypted upstream"),
        );
    }
    fragments.sort_by_key(|fragment| u16::from_be_bytes([fragment[6], fragment[7]]) & 0x1fff);
    fragments
}
fn assert_fragments(packet: &[u8], fragments: &[Vec<u8>], body: &[u8]) {
    let mut restored = Vec::new();
    for (index, fragment) in fragments.iter().enumerate() {
        assert!(fragment.len() <= 1280);
        assert_eq!(fragment[0], packet[0]);
        assert_eq!(fragment[8], packet[8] - 1);
        assert_eq!(&fragment[4..6], &packet[4..6]);
        assert_eq!(&fragment[12..24], &packet[12..24]);
        assert_eq!(reference_checksum(&fragment[..24]), 0);
        let flags = u16::from_be_bytes([fragment[6], fragment[7]]);
        assert_eq!(usize::from(flags & 0x1fff) * 8, restored.len());
        assert_eq!(flags & 0x2000 != 0, index == 0);
        restored.extend_from_slice(&fragment[24..]);
    }
    assert_eq!(restored, body);
}
async fn expired_ipv4(fixture: &mut Fixture) {
    let mut v4 = ipv4("10.10.0.7", "10.20.0.8", 253, 0, &[4; 16]);
    v4[8] = 1;
    v4[10..12].fill(0);
    let checksum = reference_checksum(&v4[..24]);
    v4[10..12].copy_from_slice(&checksum.to_be_bytes());
    fixture.peers[A].send(&v4).await;
    let reply = fixture.peers[A]
        .receive(DELIVERY)
        .await
        .expect("IPv4 TTL expiry did not return ICMP");
    let header = validate_control(&reply, "10.77.0.1", "10.10.0.7", 11, 0);
    assert_eq!(&reply[header + 8..], v4.as_slice());
}
async fn expired_hop_scenario(fixture: &mut Fixture) {
    let mut v6 = ipv6("fd10::7", "fd20::8", 253, &[6; 16]);
    v6[7] = 1;
    fixture.peers[A].send(&v6).await;
    let reply = fixture.peers[A]
        .receive(DELIVERY)
        .await
        .expect("IPv6 hop expiry did not return ICMP");
    let header = validate_control(&reply, "fd77::1", "fd10::7", 3, 0);
    assert_eq!(&reply[header + 8..], v6.as_slice());
    fixture.peers[B]
        .expect_quiet("expired hop was forwarded to site B")
        .await;
}

async fn pmtu_scenario(fixture: &mut Fixture) {
    ipv4_frag_needed(fixture).await;
    let v6 = ipv6("fd10::7", "2001:db8:feed::9", 253, &[6; 1352]);
    fixture.peers[A].send(&v6).await;
    let reply = fixture.peers[A]
        .receive(DELIVERY)
        .await
        .expect("IPv6 packet did not return Packet Too Big");
    let header = validate_control(&reply, "fd77::1", "fd10::7", 2, 0);
    assert_eq!(&reply[header + 4..header + 8], &1280u32.to_be_bytes());
    assert_eq!(&reply[header + 8..], &v6[..1232]);
    assert!(reply.len() <= 1280);
    fixture.peers[UPSTREAM]
        .expect_quiet("PMTU rejected packet reached encrypted egress")
        .await;
}
async fn ipv4_frag_needed(fixture: &mut Fixture) {
    let v4 = ipv4("10.10.0.7", "198.51.100.9", 253, 0x4000, &[4; 1368]);
    fixture.peers[A].send(&v4).await;
    let reply = fixture.peers[A]
        .receive(DELIVERY)
        .await
        .expect("DF packet did not return frag-needed");
    let header = validate_control(&reply, "10.77.0.1", "10.10.0.7", 3, 4);
    assert_eq!(&reply[header + 6..header + 8], &1280u16.to_be_bytes());
    assert_eq!(&reply[header + 8..], &v4[..548]);
    assert!(reply.len() <= 576);
}
