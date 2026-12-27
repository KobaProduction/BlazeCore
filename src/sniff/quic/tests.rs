use super::*;

#[test]
fn initial_reorder_retry_matches_short_destination_id_and_exact_token() {
    let packet = blazecore_test_support::quic::rfc9369_v2_client_initial();
    // The published RFC 9369 A.2 example carries packet number 2.
    let next = standalone_initial(&packet).unwrap();
    let original = RetryOriginal::from_initial(&next);
    assert!(InitialReorderFlight::start_cold(&packet).is_none());
    assert!(original.matches_reorder_cold_initial(&packet));
    assert_eq!(original.reorder_cold_packet_number(&packet), Some(2));
    let mut corrupted = packet.clone();
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(original.matches_reorder_cold_initial(&corrupted));
    assert_eq!(original.reorder_cold_packet_number(&corrupted), None);
    retry_token(original, next);
}
fn retry_token(original: RetryOriginal, mut next: Initial<'_>) {
    let hint = RetryHint {
        destination_id: b"id"[..].into(),
        token: b"opaque"[..].into(),
    };
    next.destination_id = b"id";
    next.token = b"opaque";
    assert!(original.matches_retry_initial(&hint, &next));
    next.token = b"other!";
    assert!(!original.matches_retry_initial(&hint, &next));
    next.token = b"";
    assert!(!original.matches_retry_initial(&hint, &next));
}

#[test]
fn initial_reorder_requires_exact_token_equality() {
    let packet = blazecore_test_support::quic::rfc9369_v2_client_initial();
    let mut first = standalone_initial(&packet).unwrap();
    let mut second = standalone_initial(&packet).unwrap();
    assert!(same_reorder_flight(&first, &second));

    // Compare parsed header views without changing or constructing any protected packet.
    for (first_token, second_token, matches) in [
        (&b""[..], &b"saved"[..], false),
        (&b"saved"[..], &b""[..], false),
        (&b"saved"[..], &b"saved"[..], true),
        (&b"saved"[..], &b"other"[..], false),
        (&b"saved"[..], &b"saved-next"[..], false),
    ] {
        first.token = first_token;
        second.token = second_token;
        assert_eq!(same_reorder_flight(&first, &second), matches);
    }
}

#[test]
fn short_server_initial_frames_require_ack_and_allow_padding() {
    let ack = [0, 2, 0, 0, 0, 0, 0];
    assert!(validate_server_initial_frames(&ack, false).is_some());
    assert!(validate_server_initial_frames(&ack[..5], false).is_none());
    assert!(validate_server_initial_frames(&[0], false).is_none());
    assert!(validate_server_initial_frames(&[1], false).is_none());
    assert!(validate_server_initial_frames(&[1], true).is_some());
}

#[test]
fn retry_envelope_requires_complete_connection_ids_and_nonempty_token() {
    let client_id = b"clientid";
    let server_id = b"serverid";
    for (version, wire_version, kind) in
        [(Version::V1, 1u32, 0xf2), (Version::V2, 0x6b33_43cf, 0xc3)]
    {
        let (mut datagram, token_start) = envelope(kind, wire_version, client_id, server_id);
        let retry = RetryPacket::parse(&datagram).unwrap();
        assert_eq!(retry.token, b"token");
        assert_eq!(retry.destination_id, client_id);
        assert_eq!(retry.source_id, server_id);
        assert!(same_version(retry.version, version));
        invalid_envelope(&mut datagram, token_start);
    }
}
fn envelope(kind: u8, wire_version: u32, client_id: &[u8], server_id: &[u8]) -> (Vec<u8>, usize) {
    let mut datagram = vec![kind];
    datagram.extend_from_slice(&wire_version.to_be_bytes());
    datagram.push(8);
    datagram.extend_from_slice(client_id);
    datagram.push(8);
    datagram.extend_from_slice(server_id);
    let token_start = datagram.len();
    datagram.extend_from_slice(b"token");
    datagram.extend_from_slice(&[0; RETRY_INTEGRITY_TAG_BYTES]);
    (datagram, token_start)
}
fn invalid_envelope(datagram: &mut Vec<u8>, token_start: usize) {
    let mut mismatched = datagram.clone();
    mismatched[5] = 21;
    assert!(RetryPacket::parse(&mismatched).is_none());
    mismatched = datagram.clone();
    mismatched[1..5].copy_from_slice(&0u32.to_be_bytes());
    assert!(RetryPacket::parse(&mismatched).is_none());
    assert!(RetryPacket::parse(&datagram[..token_start - 1]).is_none());
    datagram.drain(token_start..token_start + b"token".len());
    assert!(RetryPacket::parse(datagram).is_none());
    datagram.resize(MAX_INITIAL_BYTES + 1, 0);
    assert!(RetryPacket::parse(datagram).is_none());
}
fn crypto(frames: &mut Vec<u8>, offset: usize, bytes: &[u8]) {
    frames.push(6);
    for value in [offset, bytes.len()] {
        quinn::VarInt::try_from(value).unwrap().encode(frames);
    }
    frames.extend_from_slice(bytes);
}

#[test]
fn initial_reorder_flight_requires_increasing_contiguous_parts_until_complete() {
    let record = crate::sniff::tests::hello(&rustls::version::TLS13, true);
    let hello = &record[TLS_RECORD_HEADER..];
    let mut flight = InitialReorderFlight {
        crypto: hello[..4].to_vec(),
        size: hello.len(),
        last_packet_number: 0,
    };
    for (number, range, complete) in [
        (1, 4..20, false),
        (2, 20..64, false),
        (3, 64..hello.len(), true),
    ] {
        push(&mut flight, number, range, hello, complete);
    }
    assert_eq!(flight.crypto, hello);
}
fn push(
    flight: &mut InitialReorderFlight,
    number: u64,
    range: std::ops::Range<usize>,
    hello: &[u8],
    complete: bool,
) {
    let mut frames = Vec::new();
    crypto(&mut frames, range.start, &hello[range]);
    assert!(flight.push_frames(number - 1, &frames).is_none());

    let next = flight.push_frames(number, &frames).unwrap();
    assert_eq!(next.packet_number, number);
    assert_eq!(next.complete, complete);
    assert!(flight.crypto.capacity() <= MAX_CLIENT_HELLO_BYTES);
}
#[test]
fn fragmented_repeat_counts_new_crypto_in_a_fresh_assembly() {
    let record = crate::sniff::tests::hello(&rustls::version::TLS13, true);
    let hello = &record[TLS_RECORD_HEADER..];
    let mut first = Vec::new();
    let mut continuation = Vec::new();
    crypto(&mut first, 0, &hello[..64]);
    crypto(&mut continuation, 64, &hello[64..]);
    let mut cold = CryptoBytes::default();
    assert!(matches!(
        repeat_frames(&mut cold, &first),
        Some(HelloProgress::Incomplete { repeat: true })
    ));

    assert!(matches!(
        repeat_frames(&mut CryptoBytes::default(), &continuation),
        Some(HelloProgress::Incomplete { repeat: false })
    ));
    after_retry(&first, &continuation);
}
fn after_retry(first: &[u8], continuation: &[u8]) {
    let mut after_retry = CryptoBytes::default();
    assert!(matches!(
        repeat_frames(&mut after_retry, first),
        Some(HelloProgress::Incomplete { repeat: true })
    ));
    let ack_and_padding = [2, 0, 0, 0, 0, 0];
    for redundant in [first, ack_and_padding.as_slice()] {
        assert!(matches!(
            repeat_frames(&mut after_retry, redundant),
            Some(HelloProgress::Incomplete { repeat: false })
        ));
    }
    assert!(matches!(
        repeat_frames(&mut after_retry, continuation),
        Some(HelloProgress::Complete)
    ));
}
#[test]
fn reordered_repeat_waits_for_the_complete_client_hello_header() {
    let record = crate::sniff::tests::hello(&rustls::version::TLS13, true);
    let hello = &record[TLS_RECORD_HEADER..];
    let tail = frame(64, &hello[64..]);
    let header_start = frame(0, &hello[..2]);
    let header_end = frame(2, &hello[2..4]);
    let gap = frame(4, &hello[4..64]);
    let ack_and_padding = [2, 0, 0, 0, 0, 0];

    let mut received = CryptoBytes::default();
    assert!(repeat_frames(&mut received, &ack_and_padding).is_none());
    for frames in [&tail[..], &header_start, &tail, &ack_and_padding] {
        pending(&mut received, frames, false);
    }
    pending(&mut received, &header_end, true);
    pending(&mut received, &tail, false);
    assert!(matches!(
        repeat_frames(&mut received, &gap),
        Some(HelloProgress::Complete)
    ));
}
fn pending(received: &mut CryptoBytes, frames: &[u8], expected: bool) {
    assert!(
        matches!(repeat_frames(received,frames),Some(HelloProgress::Incomplete{repeat})if repeat==expected)
    );
}
fn frame(offset: usize, bytes: &[u8]) -> Vec<u8> {
    let mut frames = Vec::new();
    crypto(&mut frames, offset, bytes);
    frames
}
#[test]
fn reordered_repeat_rejects_non_client_hello_and_invalid_ranges() {
    for invalid in [
        frame(0, &[2]),                      // A known non-ClientHello type.
        frame(0, &[1, 0, 0xff, 0]),          // Oversized declared ClientHello.
        frame(0, &[1, 0, 0, 4]),             // Extent exceeds declared message.
        frame(64, &[2]),                     // Conflicts with the retained byte.
        frame(MAX_CLIENT_HELLO_BYTES, &[1]), // Out of bounds before header.
        vec![6, 65, 4],                      // Malformed CRYPTO frame.
    ] {
        let mut received = CryptoBytes::default();
        assert!(matches!(
            repeat_frames(&mut received, &frame(64, &[1])),
            Some(HelloProgress::Incomplete { repeat: false })
        ));
        assert!(repeat_frames(&mut received, &invalid).is_none());
    }
}

#[test]
fn crypto_reassembly_supports_gaps_and_rejects_conflicting_overlap() {
    let record = crate::sniff::tests::hello(&rustls::version::TLS13, true);
    let hello = &record[TLS_RECORD_HEADER..];
    let mut frames = vec![0, 1, 2, 0, 0, 0, 0];
    crypto(&mut frames, 0, &hello[..64]);
    let mut received = CryptoBytes::default();
    assert_pending(&mut received, &frames);
    let gap = frame(65, &hello[65..]);
    assert_pending(&mut received, &gap);

    conflicting(&frames, hello);
    let mut bridge = Vec::new();
    crypto(&mut bridge, 63, &hello[63..66]);
    let Some(Progress::Finished(hostname)) = inspect_frames(&mut received, &bridge) else {
        panic!("ClientHello should be complete");
    };
    assert_eq!(hostname.as_deref(), Some("sniff.example"));
}
fn assert_pending(received: &mut CryptoBytes, frames: &[u8]) {
    assert!(matches!(
        inspect_frames(received, frames),
        Some(Progress::Pending)
    ));
}
fn conflicting(frames: &[u8], hello: &[u8]) {
    let mut conflict = Vec::new();
    let mut altered = hello[63..].to_vec();
    altered[0] ^= 1;
    crypto(&mut conflict, 63, &altered);
    let mut conflicting = CryptoBytes::default();
    assert!(inspect_frames(&mut conflicting, frames).is_some());
    assert!(inspect_frames(&mut conflicting, &conflict).is_none());
}
