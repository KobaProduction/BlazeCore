use super::*;

// Fixtures from sing-box common/sniff/{stun,dtls}_test.go at 0af5fae7.
pub(crate) fn stun_packet() -> Vec<u8> {
    hex("000100002112a44224b1a025d0c180c484341306")
}

fn add_stun_attribute(packet: &mut Vec<u8>, kind: u16, len: u16) {
    packet.extend_from_slice(&kind.to_be_bytes());
    packet.extend_from_slice(&len.to_be_bytes());
    packet.resize(packet.len() + usize::from(len).next_multiple_of(4), 0);
    let body_len = u16::try_from(packet.len() - 20).unwrap();
    packet[2..4].copy_from_slice(&body_len.to_be_bytes());
}

#[test]
fn stun_repeat_copies_only_supported_binding_requests() {
    let mut request = stun_packet();
    assert!(stun_binding_request(&request));
    for (kind, len) in [(0x0006, 3), (0x0024, 4), (0x8029, 8), (0x0008, 20)] {
        add_stun_attribute(&mut request, kind, len);
    }
    add_stun_attribute(&mut request, 0x8028, 4);
    assert!(stun_binding_request(&request));

    add_stun_attribute(&mut request, 0x8022, 4);
    assert_eq!(stun_repeat_eligibility(&request), Some(false));
    assert_eq!(stun_repeat_eligibility(&request[..request.len() - 1]), None);

    unsupported();
    oversized();
    let mut indication = stun_packet();
    indication[1] = 0x11;
    assert_eq!(stun_repeat_eligibility(&indication), Some(false));
}
fn unsupported() {
    for (kind, len) in [
        (0x0002, 8),
        (0x0003, 4),
        (0x0025, 0),
        (0x0027, 2),
        (0x0024, 0),
    ] {
        let mut request = stun_packet();
        add_stun_attribute(&mut request, kind, len);
        assert_eq!(classify(&request), Some(Protocol::Stun));
        assert!(!stun_binding_request(&request));
    }
}
fn oversized() {
    let mut oversized = stun_packet();
    for _ in 0..3 {
        add_stun_attribute(&mut oversized, 0x8022, 400);
    }
    assert_eq!(classify(&oversized), Some(Protocol::Stun));
    assert!(!stun_binding_request(&oversized));
}
pub(crate) fn dtls_packet() -> Vec<u8> {
    hex(
        "16fefd0000000000000000007e010000720000000000000072fefd668a43523798e064bd806d0c87660de9c611a59bbdfc3892c4e072d94f2cafc40000000cc02bc02fc00ac014c02cc0300100003c000d0010000e0403050306030401050106010807ff01000100000a00080006001d00170018000b00020100000e000900060008000700010000170000",
    )
}

fn hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn reference_packets_and_truncations() {
    for (packet, protocol) in [
        (stun_packet(), Protocol::Stun),
        (dtls_packet(), Protocol::Dtls),
        (
            hex(
                "17fefd000100000000000100440001000000000001a4f682b77ecadd10f3f3a2f78d90566212366ff8209fd77314f5a49352f9bb9bd12f4daba0b4736ae29e46b9714d3b424b3e6d0234736619b5aa0d3f",
            ),
            Protocol::Dtls,
        ),
    ] {
        assert_eq!(classify(&packet), Some(protocol));
        for len in 0..packet.len() {
            assert_eq!(classify(&packet[..len]), None, "{protocol:?}: {len}");
        }
        let mut trailing = packet;
        trailing.push(0);
        assert_eq!(classify(&trailing), None);
    }
}

#[test]
fn discord_ip_discovery_only_matches_requests() {
    let mut request = [0; 74];
    request[..4].copy_from_slice(&[0, 1, 0, 70]);
    for (ssrc, port) in [(0u32, 0u16), (0x21_12_a4_42, 0), (u32::MAX, 54321)] {
        request[4..8].copy_from_slice(&ssrc.to_be_bytes());
        request[72..].copy_from_slice(&port.to_be_bytes());
        assert_eq!(classify(&request), Some(Protocol::Discord));
    }

    assert_eq!(classify(&request[..73]), None);
    assert_eq!(classify(&[request.as_slice(), &[0]].concat()), None);
    for (index, value) in [(0, 1), (1, 2), (2, 1), (3, 69), (8, b'1'), (71, b'1')] {
        let mut invalid = request;
        invalid[index] = value;
        assert_eq!(classify(&invalid), None, "invalid byte at {index}");
    }
    let mut rtp = request;
    rtp[..2].copy_from_slice(&[0x80, 0x78]);
    assert_eq!(classify(&rtp), None);
}

#[test]
fn stun_attributes_and_transaction_ids() {
    let mut packet = stun_packet();
    for txid in [0, 255] {
        packet[8..20].fill(txid);
        assert_eq!(classify(&packet), Some(Protocol::Stun));
    }
    packet[1] = 3; // TURN Allocate is STUN-formatted too.
    packet[3] = 8;
    packet.extend_from_slice(&[0x80, 0xff, 0, 1, 42, 255, 255, 255]);
    assert_eq!(classify(&packet), Some(Protocol::Stun));
    for (index, value) in [(0, 0x40), (0, 0x80), (4, 0), (3, 7), (23, 5)] {
        let mut invalid = packet.clone();
        invalid[index] = value;
        assert_eq!(classify(&invalid), None);
    }
}

#[test]
fn dtls_records_versions_and_unsupported_headers() {
    let hello = dtls_packet();
    let mut packet = hello.clone();
    packet.extend_from_slice(&hello);
    assert_eq!(classify(&packet), Some(Protocol::Dtls));
    packet.pop();
    assert_eq!(classify(&packet), None);
    for version in [0xfd, 0xff] {
        for content_type in [20, 21, 22, 23, 24, 26] {
            let mut packet = hello.clone();
            packet[0] = content_type;
            packet[2] = version;
            packet[3..11].fill(255);
            assert_eq!(classify(&packet), Some(Protocol::Dtls));
        }
    }
    for (index, value) in [(0, 25), (0, 32), (0, 128), (1, 3), (2, 0xfc)] {
        let mut packet = hello.clone();
        packet[index] = value;
        assert_eq!(classify(&packet), None);
    }
}

#[test]
fn dtls_repeat_requires_one_complete_initial_client_hello() {
    let hello = dtls_packet();
    assert_eq!(dtls_repeat_eligibility(&hello), Some(true));
    let mut legacy_record = hello.clone();
    legacy_record[2] = 0xff;
    assert_eq!(dtls_repeat_eligibility(&legacy_record), Some(true));

    for &(index, value) in INVALID {
        let mut ineligible = hello.clone();
        ineligible[index] = value;
        assert_eq!(
            dtls_repeat_eligibility(&ineligible),
            Some(false),
            "byte {index}"
        );
    }
    let mut coalesced = hello.clone();
    coalesced.extend_from_slice(&hello);
    assert_eq!(dtls_repeat_eligibility(&coalesced), Some(false));
    assert_eq!(dtls_repeat_eligibility(&hello[..hello.len() - 1]), None);
}
const INVALID: &[(usize, u8)] = &[
    (0, 23),
    (4, 1),
    (10, 1),
    (13, 2),
    (18, 1),
    (21, 1),
    (24, 1),
    (26, 0xfc),
    (59, 33),
    (60, 1),
    (62, 3),
    (75, 0),
];
