use super::super::DTLS_RECORD_HEADER_LEN;
use super::*;

fn fragment(hello: &[u8], sequence: u8, offset: usize, end: usize) -> Vec<u8> {
    let body_start = DTLS_RECORD_HEADER_LEN + DTLS_HANDSHAKE_HEADER_LEN;
    let mut packet = hello[..body_start].to_vec();
    let length = end - offset;
    packet[10] = sequence;
    let record_length = u16::try_from(DTLS_HANDSHAKE_HEADER_LEN + length).unwrap();
    packet[11..13].copy_from_slice(&record_length.to_be_bytes());
    let handshake = &mut packet[DTLS_RECORD_HEADER_LEN..];
    handshake[6..9].copy_from_slice(&(offset as u32).to_be_bytes()[1..]);
    handshake[9..12].copy_from_slice(&(length as u32).to_be_bytes()[1..]);
    packet.extend_from_slice(&hello[body_start + offset..body_start + end]);
    packet
}

fn flight(packet: &[u8]) -> DtlsClientHelloFlight {
    let Some(DtlsClientHelloStart::Fragmented(flight)) = DtlsClientHelloFlight::start(packet, true)
    else {
        panic!("expected a first DTLS fragment");
    };
    flight
}

fn push_cold(flight: &mut DtlsClientHelloFlight, bytes: &[u8]) -> Option<bool> {
    flight
        .push(bytes, None)
        .map(|progress| matches!(progress, DtlsClientHelloProgress::Complete(_)))
}

#[test]
fn dtls_fragmented_client_hello_requires_contiguous_epoch_zero_flight() {
    let mut hello = super::super::tests::dtls_packet();
    let body_start = DTLS_RECORD_HEADER_LEN + DTLS_HANDSHAKE_HEADER_LEN;
    let body_end = hello.len() - body_start;
    let first = fragment(&hello, 0, 0, 40);
    let second = fragment(&hello, 2, 40, 80);
    let last = fragment(&hello, 3, 80, body_end);

    assert!(DtlsClientHelloFlight::start(&second, false).is_none());
    invalid_fragments(&hello, &first, &second);
    let mut assembled = flight(&first);
    assert_eq!(push_cold(&mut assembled, &second), Some(false));
    assert_eq!(push_cold(&mut assembled, &last), Some(true));

    hello[body_start + 35] = 1; // Nonempty legacy cookie.
    let mut assembled = flight(&fragment(&hello, 0, 0, 40));
    assert_eq!(push_cold(&mut assembled, &second), Some(false));
    assert_eq!(push_cold(&mut assembled, &last), None);
}
fn invalid_fragments(hello: &[u8], first: &[u8], second: &[u8]) {
    for invalid in [
        fragment(hello, 0, 40, 80), // Repeated record sequence.
        fragment(hello, 1, 0, 40),  // Offset zero requires record zero.
        fragment(hello, 1, 39, 80), // Overlap.
    ] {
        assert_eq!(push_cold(&mut flight(first), &invalid), None);
    }
    for (index, replacement) in [(2, 0xff), (4, 1), (18, 1)] {
        let mut invalid = second.to_vec();
        invalid[index] = replacement;
        assert_eq!(push_cold(&mut flight(first), &invalid), None);
    }
}
#[test]
fn dtls_fragmented_client_hello_reassembles_reverse_order_with_exact_duplicates() {
    let hello = super::super::tests::dtls_packet();
    let body_end = hello.len() - DTLS_RECORD_HEADER_LEN - DTLS_HANDSHAKE_HEADER_LEN;
    let first = fragment(&hello, 0, 0, 40);
    let second = fragment(&hello, 2, 40, 80);
    let last = fragment(&hello, 3, 80, body_end);

    reverse(&first, &second, &last);
    let mut corrupt = second.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    assert!(flight(&second).push(&corrupt, None).is_none());
    let mut bounded = flight(&fragment(&hello, 4, 4, 5));
    for offset in (1..=3).rev() {
        assert!(matches!(
            bounded.push(&fragment(&hello, offset as u8, offset, offset + 1), None),
            Some(DtlsClientHelloProgress::Incomplete)
        ));
    }
    assert!(bounded.push(&fragment(&hello, 0, 0, 1), None).is_none());
}
fn reverse(first: &[u8], second: &[u8], last: &[u8]) {
    let mut assembled = flight(last);
    assert!(matches!(
        assembled.push(second, None),
        Some(DtlsClientHelloProgress::Incomplete)
    ));
    assert!(matches!(
        assembled.push(second, None),
        Some(DtlsClientHelloProgress::Duplicate)
    ));
    assert!(matches!(
        assembled.push(first, None),
        Some(DtlsClientHelloProgress::Complete(_))
    ));
}
#[test]
fn dtls_grouped_records_are_validated_atomically() {
    let hello = super::super::tests::dtls_packet();
    let end = hello.len() - DTLS_RECORD_HEADER_LEN - DTLS_HANDSHAKE_HEADER_LEN;
    let first = fragment(&hello, 0, 0, 20);
    let middle = fragment(&hello, 4, 20, 40);
    let last = fragment(&hello, 2, 40, end);
    let grouped = [last.as_slice(), middle.as_slice()].concat();
    let all = [grouped.as_slice(), first.as_slice()].concat();
    all_records(&all, &middle);
    mixed_records(&grouped, &first, &last);
    let oversized: Vec<_> = (0..5)
        .flat_map(|offset| fragment(&hello, offset as u8, offset, offset + 1))
        .collect();
    assert!(DtlsClientHelloFlight::start(&oversized, true).is_none());
}
fn all_records(all: &[u8], middle: &[u8]) {
    assert!(DtlsClientHelloFlight::start(all, false).is_none());
    assert!(matches!(
        DtlsClientHelloFlight::start(all, true),
        Some(DtlsClientHelloStart::Assembled(Some(_)))
    ));
    let records = dtls_cold_records(all).unwrap().collect::<Vec<_>>();
    assert_eq!(
        records
            .iter()
            .map(|record| record.number)
            .collect::<Vec<_>>(),
        [2, 4, 0]
    );
    assert_eq!(records[1].bytes, middle);
}
fn mixed_records(grouped: &[u8], first: &[u8], last: &[u8]) {
    let mut assembled = flight(grouped);
    assert!(matches!(
        assembled.push(grouped, None),
        Some(DtlsClientHelloProgress::Duplicate)
    ));
    let mixed = [first, last].concat();
    assert!(assembled.push(&mixed, None).is_none());
    let repeated = [last, last].concat();
    assert!(assembled.push(&repeated, None).is_none());
    let mut trailing = first.to_vec();
    trailing.extend_from_slice(&last[..last.len() - 1]);
    assert!(assembled.push(&trailing, None).is_none());
    assert_eq!(push_cold(&mut assembled, first), Some(true));
}
const COOKIE: &[u8] = b"echo";
#[test]
fn dtls_cookie_continuation_checks_echoed_cookie_identity_and_record_floor() {
    let cold_packet = super::super::tests::dtls_packet();
    let identity = cold_identity(&cold_packet);
    let check = DtlsCookieCheck {
        cookie: COOKIE,
        identity: &identity,
        floor: 2,
    };
    let start = DTLS_RECORD_HEADER_LEN + DTLS_HANDSHAKE_HEADER_LEN;
    let (mut reply, total) = cookie_reply(&cold_packet, start);
    let single = fragment(&reply, 3, 0, total);
    check_single(&single, check);
    check_fragmented_cookie_hello(&reply, total, check);

    reply[start + 2] ^= 1; // Change the client random.
    assert!(
        DtlsClientHelloFlight::start_cookie(&fragment(&reply, 3, 0, total), check, false).is_none()
    );
    verify(&cold_packet, start);
}
fn cold_identity(cold_packet: &[u8]) -> DtlsIdentity {
    let Some(DtlsClientHelloStart::Complete(cold)) =
        DtlsClientHelloFlight::start(cold_packet, false)
    else {
        panic!("expected a complete initial ClientHello");
    };
    cold.identity()
}
fn cookie_reply(cold_packet: &[u8], start: usize) -> (Vec<u8>, usize) {
    let mut reply = cold_packet.to_vec();
    reply[start + 35] = COOKIE.len() as u8;
    reply.splice(start + 36..start + 36, COOKIE.iter().copied());
    let total = reply.len() - start;
    reply[14..17].copy_from_slice(&(total as u32).to_be_bytes()[1..]);
    reply[18] = 1;
    (reply, total)
}
fn check_single(single: &[u8], check: DtlsCookieCheck<'_>) {
    assert!(matches!(
        DtlsClientHelloFlight::start_cookie(single, check, false),
        Some(DtlsClientHelloStart::Complete(_))
    ));
    assert!(
        DtlsClientHelloFlight::start_cookie(single, DtlsCookieCheck { floor: 3, ..check }, false)
            .is_none()
    );
    wrong_cookie(single, check);
}
fn wrong_cookie(single: &[u8], check: DtlsCookieCheck<'_>) {
    assert!(
        DtlsClientHelloFlight::start_cookie(
            single,
            DtlsCookieCheck {
                cookie: b"other",
                ..check
            },
            false,
        )
        .is_none()
    );
}
fn verify(cold_packet: &[u8], start: usize) {
    let mut verify = cold_packet[..start].to_vec();
    verify[10] = 2;
    verify[11..13].copy_from_slice(&19u16.to_be_bytes());
    verify[13] = 3;
    verify[16] = 7;
    verify[24] = 7;
    verify.extend_from_slice(&[0xfe, 0xff, COOKIE.len() as u8]);
    verify.extend_from_slice(COOKIE);
    let parsed = DtlsHelloVerify::parse(&verify).unwrap();
    assert_eq!(parsed.record_number, 2);
    let challenge = parsed.into_challenge();
    assert!(challenge.matches(&DtlsHelloVerify::parse(&verify).unwrap()));
    *verify.last_mut().unwrap() ^= 1;
    assert!(!challenge.matches(&DtlsHelloVerify::parse(&verify).unwrap()));
}
fn check_fragmented_cookie_hello(reply: &[u8], total: usize, check: DtlsCookieCheck<'_>) {
    let first = fragment(reply, 3, 0, 40);
    let Some(DtlsClientHelloStart::Fragmented(mut assembled)) =
        DtlsClientHelloFlight::start_cookie(&first, check, true)
    else {
        panic!("expected a cookie ClientHello fragment");
    };
    let last = fragment(reply, 4, 40, total);
    let grouped = [last.as_slice(), first.as_slice()].concat();
    grouped_cookie(&grouped, check);
    assert!(matches!(
        assembled.push(&last, Some(check)),
        Some(DtlsClientHelloProgress::Complete(_))
    ));
    tail(&first, &last, check);
    head(&first, &last, check);
}
fn grouped_cookie(grouped: &[u8], check: DtlsCookieCheck<'_>) {
    assert!(matches!(
        DtlsClientHelloFlight::start_cookie(grouped, check, true),
        Some(DtlsClientHelloStart::Assembled(None))
    ));
    assert!(
        DtlsClientHelloFlight::start_cookie(grouped, DtlsCookieCheck { floor: 3, ..check }, true)
            .is_none()
    );
}
fn tail(first: &[u8], last: &[u8], check: DtlsCookieCheck<'_>) {
    assert!(DtlsClientHelloFlight::start_cookie(last, check, false).is_none());
    let Some(DtlsClientHelloStart::Fragmented(mut assembled)) =
        DtlsClientHelloFlight::start_cookie(last, check, true)
    else {
        panic!("expected a cookie ClientHello tail");
    };
    assert!(matches!(
        assembled.push(first, Some(check)),
        Some(DtlsClientHelloProgress::Complete(_))
    ));
}
fn head(first: &[u8], last: &[u8], check: DtlsCookieCheck<'_>) {
    let Some(DtlsClientHelloStart::Fragmented(mut assembled)) =
        DtlsClientHelloFlight::start_cookie(first, check, true)
    else {
        panic!("expected a cookie ClientHello head");
    };
    assert!(
        assembled
            .push(last, Some(DtlsCookieCheck { floor: 3, ..check }))
            .is_none()
    );
}
