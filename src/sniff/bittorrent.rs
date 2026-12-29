pub(super) const HANDSHAKE: &[u8] = b"\x13BitTorrent protocol";

// uTP v1 ST_SYN carries no application payload. It has not yet received
// a peer timestamp from which to compute timestamp_difference_microseconds.
pub(super) fn utp_syn(packet: &[u8]) -> bool {
    let Some((header, mut tail)) = packet.split_at_checked(20) else {
        return false;
    };
    if header[0] != 0x41 || header[8..12] != [0; 4] {
        return false;
    }
    let mut extension = header[1];
    while extension != 0 {
        let [next, size, data @ ..] = tail else {
            return false;
        };
        let size = usize::from(*size);
        if !valid_size(extension, size) || data.len() < size {
            return false;
        }
        extension = *next;
        tail = &data[size..];
    }
    tail.is_empty()
}

fn valid_size(extension: u8, size: usize) -> bool {
    match extension {
        1 => size >= 4 && size.is_multiple_of(4), // Selective ACK
        2 => size == 8,                           // Extension bits
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use crate::rules::Protocol;
    use crate::sniff::{SNIFF_TIMEOUT, StreamProbe, udp::classify};
    const HELLO: &[u8] = b"\x13BitTorrent protocol\x00\x00\x00\x00\x00\x00\x00\x00";

    #[tokio::test]
    async fn every_split_of_the_handshake_retains_the_original_bytes() {
        for split in 0..20 {
            let probe = StreamProbe::from_prefix(HELLO[..split].to_vec());
            assert!(probe.needs_more());
            let mut reader = &HELLO[split..];
            let result = probe.finish(&mut reader, SNIFF_TIMEOUT).await.unwrap();
            assert_eq!(result.protocol, Some(Protocol::BitTorrent));
            assert_eq!(result.hostname, None);
            assert_eq!(result.prefix, HELLO);
        }
        assert!(!StreamProbe::from_prefix(HELLO[..20].to_vec()).needs_more());
    }

    #[tokio::test(start_paused = true)]
    async fn mismatches_and_expired_partial_headers_are_replayed_without_a_label() {
        let (mut reader, _peer) = tokio::io::duplex(128);
        for bytes in [
            &HELLO[..19],
            b"\x13BitTorrent protocoX",
            b"\x12BitTorrent protocol",
        ] {
            let probe = StreamProbe::from_prefix(bytes.to_vec());
            assert_eq!(probe.needs_more(), bytes.len() == 19);
            let result = probe.finish(&mut reader, SNIFF_TIMEOUT).await.unwrap();
            assert_eq!(result.protocol, None);
            assert_eq!(result.prefix, bytes);
        }
    }

    fn syn(extension: u8, tail: &[u8]) -> Vec<u8> {
        let mut bytes = vec![
            0x41, extension, 0x12, 0x34, 5, 6, 7, 8, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 0, 0,
        ];
        bytes.extend_from_slice(tail);
        bytes
    }

    #[test]
    fn only_a_complete_syn_and_exact_extension_chain_identify_utp() {
        let packet = syn(2, &[1, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4]);
        for len in 0..packet.len() {
            assert_eq!(classify(&packet[..len]), None, "truncated at {len}");
        }
        assert_eq!(classify(&packet), Some(Protocol::Utp));
        assert_eq!(classify(&syn(0, &[])), Some(Protocol::Utp));
        for (index, value) in [(0, 1), (0, 0x42), (8, 1), (11, 1), (1, 3), (20, 0), (30, 2)] {
            let mut invalid = packet.clone();
            invalid[index] = value;
            assert_eq!(classify(&invalid), None, "byte {index}");
        }
    }

    #[test]
    fn malformed_extension_sizes_and_trailing_payload_are_rejected() {
        for (kind, size) in [(1, 0), (1, 3), (1, 5), (2, 4), (2, 9), (3, 4)] {
            let mut packet = syn(kind, &[0, size]);
            packet.resize(22 + usize::from(size), 0);
            assert_eq!(classify(&packet), None);
        }
        assert_eq!(classify(&syn(0, &[0])), None);
        assert_eq!(classify(&syn(1, &[0, 4, 1, 2, 3, 4, 5])), None);
    }
}
