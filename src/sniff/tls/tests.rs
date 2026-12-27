use super::*;
use crate::sniff::tests::{hello, records};

#[test]
fn client_hello_field_offsets_survive_fragmentation_and_optional_extensions() {
    for with_sni in [false, true] {
        let wire = records(&hello(&rustls::version::TLS13, with_sni), 16_384);
        let handshake = &wire[TLS_RECORD_HEADER..];
        let session_id = 4 + 2 + 32;
        let suites_length = session_id + 1 + usize::from(handshake[session_id]);
        let suites_start = suites_length + 2;
        let suites_len =
            u16::from_be_bytes(handshake[suites_length..suites_start].try_into().unwrap());
        let compression = suites_start + usize::from(suites_len);
        let extensions_start = compression + 1 + usize::from(handshake[compression]) + 2;
        for size in [1, 47, handshake.len()] {
            check_positions(&wire, size, suites_start, extensions_start, with_sni);
        }
        optional(handshake, suites_start, extensions_start);
    }
}
fn check_positions(
    wire: &[u8],
    size: usize,
    suites_start: usize,
    extensions_start: usize,
    with_sni: bool,
) {
    let mut positions = TlsExtensionPositions::new([43, 43, 65535].into_iter());
    let layout = client_hello_layout(
        &records(wire, size),
        true,
        &mut positions,
        &mut TlsDnsLabelPositions::default(),
    )
    .unwrap();
    assert_eq!(layout.fields.cipher_suites_start, Some(suites_start));
    assert_eq!(layout.fields.extensions_start, Some(extensions_start));
    assert_eq!(layout.sni.is_some(), with_sni);
    let handshake = &wire[TLS_RECORD_HEADER..];
    assert_eq!(layout.hello_end, handshake.len());
    check_versions(handshake, &positions);
}
fn check_versions(handshake: &[u8], positions: &TlsExtensionPositions) {
    let supported_versions = positions.get(43).unwrap();
    assert_eq!(
        &handshake[supported_versions..supported_versions + 2],
        &[0, 43]
    );
    assert_eq!(positions.get(65535), None);
}
fn optional(handshake: &[u8], suites_start: usize, extensions_start: usize) {
    // Exercise the vectors with omitted and zero-length optional extensions.
    for end in [extensions_start - 2, extensions_start] {
        let mut fields = handshake[4..end].to_vec();
        if end == extensions_start {
            fields.last_chunk_mut::<2>().unwrap().fill(0);
        }
        let (suites, extensions) = hello_vectors(&fields).unwrap();
        assert_eq!(field_start(&fields, suites), Some(suites_start - 4));
        assert_eq!(
            extensions.and_then(|field| field_start(&fields, field)),
            None
        );
    }
}
#[test]
fn extension_positions_keep_empty_bodies_and_skip_ambiguity() {
    let extensions = [0, 9, 0, 0, 0, 10, 0, 0, 0, 9, 0, 0];
    let mut positions = TlsExtensionPositions::new([9, 10, 11].into_iter());
    assert!(scan_extensions(&extensions, &extensions, false, &mut positions).is_some());
    assert_eq!(positions.get(9), None);
    assert_eq!(positions.get(10), Some(4));
    assert_eq!(positions.get(11), None);
}

#[test]
fn client_hello_end_covers_fragmented_header_and_excludes_later_handshake_bytes() {
    let mut wire = records(&hello(&rustls::version::TLS13, false), 16_384);
    let end = wire.len() - TLS_RECORD_HEADER;
    wire.extend_from_slice(&[11, 0, 0, 0]);
    wire[3..5].copy_from_slice(&u16::try_from(end + 4).unwrap().to_be_bytes());
    for fragment in [1, 2, 3, 4, end - 1, end + 4] {
        let fragmented = records(&wire, fragment);
        assert_eq!(client_hello_end(&fragmented), Some(end));
    }
    let truncated = records(&wire, end - 1);
    assert_eq!(
        client_hello_end(&truncated[..TLS_RECORD_HEADER + end - 1]),
        None
    );
}

#[test]
fn client_hello_coalesce_preserves_byte_transcript_and_partial_suffix() {
    let whole = records(&hello(&rustls::version::TLS13, true), 16_384);
    let suffix = [0x17, 0x03, 0x03, 0x00, 0x02, 0xaa];
    let mut expected = whole.clone();
    expected.extend(suffix);
    for size in [1, 3, 73] {
        let mut prefix = records(&whole, size);
        prefix.extend(suffix);
        assert!(coalesce_client_hello(&mut prefix));
        assert_eq!(prefix, expected);
    }
}

#[test]
fn client_hello_coalesce_keeps_ineligible_prefixes_unchanged() {
    const CHUNK: usize = 73;
    let whole = records(&hello(&rustls::version::TLS13, true), 16_384);
    let fragmented = records(&whole, CHUNK);
    let mut mixed_version = fragmented.clone();
    mixed_version[TLS_RECORD_HEADER + CHUNK + 2] ^= 1;
    let mut incomplete = fragmented.clone();
    incomplete.pop();
    let mut same_record_suffix = fragmented;
    let (header, bytes) = handshake_records(&same_record_suffix).last().unwrap();
    let length = (bytes.len() + 4) as u16;
    same_record_suffix[header + 3..header + 5].copy_from_slice(&length.to_be_bytes());
    same_record_suffix.extend_from_slice(&[11, 0, 0, 0]);

    for mut prefix in [whole, mixed_version, incomplete, same_record_suffix] {
        let original = prefix.clone();
        assert!(!coalesce_client_hello(&mut prefix));
        assert_eq!(prefix, original);
    }
}

#[test]
fn sni_location_keeps_handshake_offsets_across_record_boundaries() {
    let wire = hello(&rustls::version::TLS13, true);
    let sni = client_hello_sni(&wire).unwrap();
    let (start, end) = (sni.hostname.start, sni.hostname.end);
    assert_eq!(&wire[5 + start..5 + end], b"sniff.example");
    let list = TLS_RECORD_HEADER + sni.extension_data_start;
    assert_eq!(&wire[list..list + 5], &[0, 16, 0, 0, 13]);
    for size in [1, start + 1, end] {
        let fragmented = records(&wire, size);
        assert_eq!(client_hello_sni(&fragmented).as_ref(), Some(&sni));
        check_boundary(&fragmented, end, size);
    }
    assert_eq!(client_hello_sni(&wire[..wire.len() - 1]), None);
    assert_eq!(
        client_hello_sni(&hello(&rustls::version::TLS13, false)),
        None
    );
}
fn check_boundary(fragmented: &[u8], end: usize, size: usize) {
    let boundary = handshake_record_at(fragmented, end - 1);
    assert_eq!(boundary.is_some(), !(end - 1).is_multiple_of(size));
    if let Some(boundary) = boundary {
        assert_eq!(boundary.offset as usize, (end - 1) % size);
        assert_eq!(
            boundary.header,
            (end - 1) / size * (size + TLS_RECORD_HEADER)
        );
    }
}
#[test]
fn sni_wire_offset_at_a_record_seam_precedes_the_next_header() {
    let wire = hello(&rustls::version::TLS13, true);
    let range = client_hello_sni(&wire).unwrap().hostname;
    let seam = range.start + 1;
    let fragmented = records(&wire, seam);
    let boundary = TLS_RECORD_HEADER + seam;
    assert_eq!(handshake_wire_offset(&fragmented, seam, 0), Some(boundary));
    assert_eq!(fragmented[boundary], 0x16);
    assert_eq!(
        handshake_wire_offset(&fragmented, seam + 1, 0),
        Some(boundary + TLS_RECORD_HEADER + 1)
    );
    assert_eq!(
        handshake_wire_offset(&fragmented, range.end, 0),
        Some(range.end + 2 * TLS_RECORD_HEADER)
    );
}

#[test]
fn wire_mapping_accounts_for_actual_inserted_headers_at_the_inspection_limit() {
    let mut wire = Vec::new();
    for payload in [16_384u16, 16_384, 16_384, 16_374] {
        wire.extend_from_slice(&[0x16, 3, 1]);
        wire.extend_from_slice(&payload.to_be_bytes());
        wire.resize(wire.len() + usize::from(payload), 0);
    }
    assert_eq!(
        wire.len(),
        super::super::MAX_INSPECTED_BYTES + 2 * TLS_RECORD_HEADER
    );
    let wire_offset = usize::from(u16::MAX) + 1;
    let logical_offset = wire_offset - 4 * TLS_RECORD_HEADER;
    assert_eq!(handshake_wire_offset(&wire, logical_offset, 0), None);
    assert_eq!(handshake_wire_offset(&wire, logical_offset, 1), None);
    assert_eq!(
        handshake_wire_offset(&wire, logical_offset, 2),
        Some(wire_offset)
    );
}
