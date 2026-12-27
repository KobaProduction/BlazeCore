use super::*;

pub(super) fn decode_hex(hex: &str) -> Vec<u8> {
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

pub(super) fn server_hello() -> Vec<u8> {
    // Plaintext DTLS 1.2 ServerHello with no session ID or extensions.
    let mut packet = decode_hex("16fefd00000000000000000032020000260000000000000026fefd");
    packet.extend_from_slice(&[0x5a; 32]);
    packet.extend_from_slice(&[0, 0xc0, 0x2b, 0]);
    packet
}

pub(super) fn client_hello_fragment(hello: &[u8], sequence: u8, range: Range<usize>) -> Vec<u8> {
    let fragment = &hello[25..][range.clone()];
    let mut result = hello[..25].to_vec();
    result[10] = sequence;
    result[11..13].copy_from_slice(&u16::try_from(12 + fragment.len()).unwrap().to_be_bytes());
    // Keep epoch, handshake message sequence and total logical length from the capture.
    result[19..22].copy_from_slice(&u32::try_from(range.start).unwrap().to_be_bytes()[1..]);
    result[22..25].copy_from_slice(&u32::try_from(fragment.len()).unwrap().to_be_bytes()[1..]);
    result.extend_from_slice(fragment);
    result
}

pub(super) fn complete_handshake_lengths(packet: &mut [u8]) {
    let handshake_length = u16::try_from(packet.len() - 13).unwrap().to_be_bytes();
    let body_length = u32::try_from(packet.len() - 25).unwrap().to_be_bytes();
    packet[11..13].copy_from_slice(&handshake_length);
    packet[14..17].copy_from_slice(&body_length[1..]);
    packet[22..25].copy_from_slice(&body_length[1..]);
}

pub(super) fn modeled_hello_verify_request(cookie: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; 25];
    packet[..3].copy_from_slice(&[22, 0xfe, 0xff]);
    packet[13] = 3;
    packet.extend_from_slice(&[0xfe, 0xff, u8::try_from(cookie.len()).unwrap()]);
    packet.extend_from_slice(cookie);
    complete_handshake_lengths(&mut packet);
    packet
}

pub(super) fn modeled_cookie_hello(first: &[u8], cookie: &[u8], same_random: bool) -> Vec<u8> {
    let mut packet = first.to_vec();
    let cookie_len_offset = 25 + 35 + usize::from(packet[25 + 34]);
    assert_eq!(packet[cookie_len_offset], 0);
    packet[cookie_len_offset] = u8::try_from(cookie.len()).unwrap();
    drop(packet.splice(
        cookie_len_offset + 1..cookie_len_offset + 1,
        cookie.iter().copied(),
    ));
    packet[18] = 1; // The client's handshake message sequence after HelloVerifyRequest.
    if !same_random {
        packet[27] ^= 1;
    }
    complete_handshake_lengths(&mut packet);
    packet
}

pub(super) fn fragment_profiles() -> Value {
    json!({
        "hello": {"strategy": "dtls_client_hello_repeat"},
        "fragmented": {
            "strategy": "dtls_client_hello_repeat",
            "max_initial_datagrams": 3,
            "repeat_delay_ms": 20,
        },
    })
}

pub(super) fn retry_profiles() -> Value {
    json!({
        "hello": {"strategy": "dtls_client_hello_repeat", "max_initial_datagrams": 2},
        "cookie": {
            "strategy": "dtls_client_hello_repeat",
            "max_initial_datagrams": 2,
            "repeat_after_cookie": true,
            "repeat_delay_ms": 60,
        },
    })
}

pub(super) fn reorder_profiles() -> Value {
    json!({
        "hello": {"strategy": "dtls_client_hello_repeat"},
        "cookie": {
            "strategy": "dtls_client_hello_repeat",
            "max_initial_datagrams": 2,
            "repeat_after_cookie": true,
        },
    })
}

pub(super) fn grouped_profiles() -> Value {
    json!({
        "default": {"strategy": "dtls_client_hello_repeat"},
        "grouped": {
            "strategy": "dtls_client_hello_repeat",
            "max_initial_datagrams": 2,
            "repeat_after_cookie": true,
        },
    })
}

pub(super) fn hello_fragments() -> [Vec<u8>; 3] {
    let hello = decode_hex(CLIENT_HELLO);
    let body = &hello[25..];
    assert_eq!(body.len(), 114);
    assert_eq!(body[34..36], [0, 0]);
    [
        client_hello_fragment(&hello, 0, 0..36),
        client_hello_fragment(&hello, 1, 36..72),
        client_hello_fragment(&hello, 2, 72..body.len()),
    ]
}
