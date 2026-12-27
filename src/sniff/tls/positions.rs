use super::{MAX_SPLIT_BOUNDARIES, TLS_RECORD_HEADER, handshake_records};
use crate::sniff::MAX_INSPECTED_BYTES;
use std::num::NonZeroU16;
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct HandshakeRecordPosition {
    pub header: usize,
    pub payload_len: u16,
    pub offset: u16,
}

pub(crate) fn handshake_record_at(
    prefix: &[u8],
    mut position: usize,
) -> Option<HandshakeRecordPosition> {
    for (header, payload) in handshake_records(prefix) {
        if position < payload.len() {
            return (position != 0).then_some(HandshakeRecordPosition {
                header,
                payload_len: payload.len() as u16,
                offset: position as u16,
            });
        }
        position -= payload.len();
    }
    None
}

/// Plans bounded record cuts at logical ClientHello chunk boundaries.
pub(crate) fn client_hello_record_cuts(
    prefix: &[u8],
    hello_end: usize,
    chunk_bytes: NonZeroU16,
    cuts: &mut [HandshakeRecordPosition; MAX_SPLIT_BOUNDARIES],
) -> usize {
    let bounded = &prefix[..prefix.len().min(MAX_INSPECTED_BYTES)];
    let step = usize::from(chunk_bytes.get());
    let mut count = 0;
    let mut record_start = 0;
    for (header, payload) in handshake_records(bounded) {
        let record_end = record_start + payload.len();
        let remaining = &mut cuts[count..];
        let record = (header, payload.len());
        count += record_cuts(remaining, record, record_start, hello_end, step);
        if count == cuts.len() {
            return count;
        }
        if record_end >= hello_end {
            break;
        }
        record_start = record_end;
    }
    count
}
fn record_cuts(
    cuts: &mut [HandshakeRecordPosition],
    (header, payload_len): (usize, usize),
    record_start: usize,
    hello_end: usize,
    step: usize,
) -> usize {
    let mut count = 0;
    let record_end = record_start + payload_len;
    let first = (record_start / step + 1) * step;
    // The end of an original record already provides a boundary.
    for position in (first..record_end.min(hello_end)).step_by(step) {
        cuts[count] = HandshakeRecordPosition {
            header,
            payload_len: payload_len as u16,
            offset: (position - record_start) as u16,
        };
        count += 1;
        if count == cuts.len() {
            return count;
        }
    }
    count
}
/// Maps a handshake byte boundary to the buffered TLS wire stream.
pub(crate) fn handshake_wire_offset(
    prefix: &[u8],
    mut position: usize,
    inserted_record_headers: usize,
) -> Option<usize> {
    let limit =
        MAX_INSPECTED_BYTES + inserted_record_headers.min(MAX_SPLIT_BOUNDARIES) * TLS_RECORD_HEADER;
    let bounded = &prefix[..prefix.len().min(limit)];
    for (header, payload) in handshake_records(bounded) {
        if position <= payload.len() {
            // A boundary at the end of a payload precedes the following record header.
            return Some(header + TLS_RECORD_HEADER + position);
        }
        position -= payload.len();
    }
    None
}
