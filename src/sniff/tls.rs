use std::{borrow::Cow, ops::Range};

use blazecore_domain::anti_dpi::{
    DnsLabelIndex, MAX_SPLIT_BOUNDARIES, MAX_TLS_PLAINTEXT_BYTES, TlsHelloFields, TlsRecordVersion,
};
use bytes::Buf;

pub(crate) const TLS_RECORD_HEADER: usize = 5;

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct ClientHelloSni {
    pub hostname: Range<usize>,
    pub extension_data_start: usize,
    #[cfg(test)]
    pub hello_end: usize,
}

#[derive(Default)]
pub(crate) struct TlsDnsLabelPositions {
    entries: [RequestedDnsLabel; 2 * MAX_SPLIT_BOUNDARIES],
    count: usize,
}

#[derive(Default)]
struct RequestedDnsLabel {
    index: Option<DnsLabelIndex>,
    range: [u8; 2],
}

impl TlsDnsLabelPositions {
    /// Accepts the labels from at most two validated split plans.
    pub(crate) fn new(indices: impl Iterator<Item = DnsLabelIndex>) -> Self {
        let mut positions = Self::default();
        for index in indices {
            if positions.entries[..positions.count]
                .iter()
                .any(|entry| entry.index == Some(index))
            {
                continue;
            }
            positions.entries[positions.count].index = Some(index);
            positions.count += 1;
        }
        positions
    }

    fn record(&mut self, hostname: &[u8]) {
        for entry in &mut self.entries[..self.count] {
            if let Some(range) = entry.index.and_then(|index| index.range(hostname)) {
                entry.range = [range.start as u8, range.end as u8];
            }
        }
    }

    pub(crate) fn get(&self, index: DnsLabelIndex) -> Option<Range<usize>> {
        let [start, end] = self.entries[..self.count]
            .iter()
            .find(|entry| entry.index == Some(index))?
            .range;
        (start < end).then_some(usize::from(start)..usize::from(end))
    }
}

pub(crate) struct ClientHelloLayout {
    pub fields: TlsHelloFields,
    pub sni: Option<ClientHelloSni>,
    pub hello_end: usize,
}

#[derive(Default)]
pub(crate) struct TlsExtensionPositions {
    entries: [RequestedExtension; 2 * MAX_SPLIT_BOUNDARIES],
    count: usize,
}

#[derive(Default)]
struct RequestedExtension {
    id: u16,
    position: ExtensionPosition,
}

#[derive(Default)]
enum ExtensionPosition {
    #[default]
    Missing,
    Unique(u32),
    Ambiguous,
}

impl TlsExtensionPositions {
    /// Accepts the marker IDs from at most two validated split plans.
    pub(crate) fn new(ids: impl Iterator<Item = u16>) -> Self {
        let mut positions = Self::default();
        for id in ids {
            if positions.entries[..positions.count]
                .iter()
                .any(|entry| entry.id == id)
            {
                continue;
            }
            positions.entries[positions.count].id = id;
            positions.count += 1;
        }
        positions
    }

    fn is_empty(&self) -> bool {
        self.count == 0
    }

    fn record(&mut self, id: u16, offset: usize) {
        if let Some(entry) = self.entries[..self.count]
            .iter_mut()
            .find(|entry| entry.id == id)
        {
            entry.position = match entry.position {
                ExtensionPosition::Missing => ExtensionPosition::Unique(offset as u32),
                _ => ExtensionPosition::Ambiguous,
            };
        }
    }

    pub(crate) fn get(&self, id: u16) -> Option<usize> {
        match self.entries[..self.count]
            .iter()
            .find(|entry| entry.id == id)?
            .position
        {
            ExtensionPosition::Unique(offset) => Some(offset as usize),
            _ => None,
        }
    }
}

/// Locates fields in a ClientHello already validated by rustls. The indices
/// count handshake bytes without TLS record headers.
pub(crate) fn client_hello_layout(
    prefix: &[u8],
    locate_sni: bool,
    positions: &mut TlsExtensionPositions,
    labels: &mut TlsDnsLabelPositions,
) -> Option<ClientHelloLayout> {
    let message = client_hello(prefix)?;
    let (cipher_suites, extensions) = hello_vectors(&message[4..])?;
    let sni = if let Some(extensions) = extensions.filter(|_| locate_sni || !positions.is_empty()) {
        scan_extensions(&message, extensions, locate_sni, positions)?
    } else {
        None
    };
    if let Some(sni) = &sni {
        labels.record(&message[sni.hostname.clone()]);
    }
    Some(ClientHelloLayout {
        fields: TlsHelloFields {
            cipher_suites_start: field_start(&message, cipher_suites),
            extensions_start: extensions.and_then(|field| field_start(&message, field)),
        },
        sni,
        hello_end: message.len(),
    })
}

#[cfg(test)]
pub(crate) fn client_hello_sni(prefix: &[u8]) -> Option<ClientHelloSni> {
    client_hello_layout(
        prefix,
        true,
        &mut TlsExtensionPositions::default(),
        &mut TlsDnsLabelPositions::default(),
    )?
    .sni
}

pub(crate) fn client_hello_server_name(prefix: &[u8]) -> Option<String> {
    let message = client_hello(prefix)?;
    let (_, extensions) = hello_vectors(&message[4..])?;
    let sni = scan_extensions(
        &message,
        extensions?,
        true,
        &mut TlsExtensionPositions::default(),
    )??;
    String::from_utf8(message[sni.hostname].to_vec()).ok()
}

fn locate_client_hello_sni(message: &[u8], extension_data: &[u8]) -> Option<ClientHelloSni> {
    let field = hostname(extension_data)?;
    let offset = field_start(message, field)?;
    Some(ClientHelloSni {
        hostname: offset..offset + field.len(),
        extension_data_start: field_start(message, extension_data)?,
        #[cfg(test)]
        hello_end: message.len(),
    })
}

fn field_start(message: &[u8], field: &[u8]) -> Option<usize> {
    if field.is_empty() {
        return None;
    }
    field.as_ptr().addr().checked_sub(message.as_ptr().addr())
}

fn client_hello(prefix: &[u8]) -> Option<Cow<'_, [u8]>> {
    let bounded = &prefix[..prefix.len().min(super::MAX_INSPECTED_BYTES)];
    let mut records = handshake_records(bounded);
    let (_, first) = records.next()?;
    if first[0] != 1 {
        return None;
    }
    if let Some(message) = complete_hello(first) {
        return Some(Cow::Borrowed(message));
    }
    let mut message = first.to_vec();
    for (_, payload) in records {
        message.extend_from_slice(payload);
        if let Some(len) = complete_hello(&message).map(<[u8]>::len) {
            message.truncate(len);
            return Some(Cow::Owned(message));
        }
    }
    None
}

fn complete_hello(message: &[u8]) -> Option<&[u8]> {
    message.get(..client_hello_length(message)?)
}

fn client_hello_length(bytes: &[u8]) -> Option<usize> {
    let &[1, hi, mid, lo] = bytes.get(..4)? else {
        return None;
    };
    let len = u32::from_be_bytes([0, hi, mid, lo]) as usize;
    Some(4 + len)
}

/// Returns the logical end of an already validated ClientHello without copying its payload.
pub(crate) fn client_hello_end(prefix: &[u8]) -> Option<usize> {
    let bounded = &prefix[..prefix.len().min(super::MAX_INSPECTED_BYTES)];
    let mut records = handshake_records(bounded);
    let (mut read, end) = read_header(&mut records)?;
    if read < end {
        for (_, payload) in records {
            read += payload.len();
            if read >= end {
                break;
            }
        }
    }
    (read >= end).then_some(end)
}
fn read_header<'a>(
    records: &mut impl Iterator<Item = (usize, &'a [u8])>,
) -> Option<(usize, usize)> {
    let mut header = [0; 4];
    let mut read = 0;
    for (_, payload) in records.by_ref() {
        let count = payload.len().min(header.len() - read);
        header[read..read + count].copy_from_slice(&payload[..count]);
        read += payload.len();
        if read >= header.len() {
            break;
        }
    }
    let end = client_hello_length(&header[..read.min(header.len())])?;
    Some((read, end))
}
/// Joins complete plaintext records containing only a validated first ClientHello.
pub(crate) fn coalesce_client_hello(prefix: &mut Vec<u8>) -> bool {
    let bounded = &prefix[..prefix.len().min(super::MAX_INSPECTED_BYTES)];
    let Some((hello_len, wire_end)) = coalescible_hello(bounded) else {
        return false;
    };

    let write = join_records(prefix, wire_end);
    prefix.copy_within(wire_end.., write);
    prefix.truncate(prefix.len() - (wire_end - write));
    prefix[3..5].copy_from_slice(&hello_len.to_be_bytes());
    true
}
fn join_records(prefix: &mut [u8], wire_end: usize) -> usize {
    let first_len = record_payload_len(prefix);
    let mut write = TLS_RECORD_HEADER + first_len;
    let mut read = write;
    // The full record sequence was checked above. Each destination is behind
    // the source, so no unread record header or payload is overwritten.
    while read < wire_end {
        let payload_len = record_payload_len(&prefix[read..]);
        let start = read + TLS_RECORD_HEADER;
        read = start + payload_len;
        prefix.copy_within(start..read, write);
        write += payload_len;
    }
    write
}
fn coalescible_hello(prefix: &[u8]) -> Option<(u16, usize)> {
    let hello_len = client_hello_end(prefix)?;
    if hello_len > usize::from(MAX_TLS_PLAINTEXT_BYTES) {
        return None;
    }
    let mut length = 0;
    for (header, payload) in handshake_records(prefix) {
        if prefix[header..header + 3] != prefix[..3] {
            return None;
        }
        length += payload.len();
        if length >= hello_len {
            return (header != 0 && length == hello_len)
                .then_some((hello_len as u16, header + TLS_RECORD_HEADER + payload.len()));
        }
    }
    None
}

fn record_payload_len(header: &[u8]) -> usize {
    usize::from(u16::from_be_bytes([header[3], header[4]]))
}

/// Changes the legacy record version of the first record of a validated ClientHello.
pub(crate) fn rewrite_client_hello_record_version(
    prefix: &mut [u8],
    hello_end: usize,
    version: TlsRecordVersion,
) -> bool {
    let first = handshake_records(prefix)
        .next()
        .is_some_and(|(_, payload)| payload.len() <= hello_end && matches!(payload, [1, ..]));
    if !first {
        return false;
    }
    let minor = match version {
        TlsRecordVersion::Tls10 => 0x01,
        TlsRecordVersion::Tls12 => 0x03,
    };
    std::mem::replace(&mut prefix[2], minor) != minor
}

mod positions;
pub(crate) use positions::{
    HandshakeRecordPosition, client_hello_record_cuts, handshake_record_at, handshake_wire_offset,
};

fn handshake_records(mut wire: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let mut header = 0;
    std::iter::from_fn(move || {
        let &[0x16, 0x03, 0..=3, hi, lo] = wire.get(..TLS_RECORD_HEADER)? else {
            return None;
        };
        let len = u16::from_be_bytes([hi, lo]);
        if !(1..=MAX_TLS_PLAINTEXT_BYTES).contains(&len) {
            return None;
        }
        let size = TLS_RECORD_HEADER + usize::from(len);
        let (record, rest) = wire.split_at_checked(size)?;
        wire = rest;
        let start = header;
        header += size;
        Some((start, &record[TLS_RECORD_HEADER..]))
    })
}

type HelloVectors<'a> = (&'a [u8], Option<&'a [u8]>);

fn hello_vectors(mut hello: &[u8]) -> Option<HelloVectors<'_>> {
    take(&mut hello, 34)?; // legacy_version and random
    let session_id_len = hello.try_get_u8().ok()?;
    take(&mut hello, usize::from(session_id_len))?;
    let suites_len = hello.try_get_u16().ok()?;
    let cipher_suites = take(&mut hello, usize::from(suites_len))?;
    let compression_len = hello.try_get_u8().ok()?;
    take(&mut hello, usize::from(compression_len))?;
    let extensions = match hello.try_get_u16() {
        Ok(len) => Some(hello.get(..usize::from(len))?),
        Err(_) if hello.is_empty() => None,
        Err(_) => return None,
    };
    Some((cipher_suites, extensions))
}

fn scan_extensions(
    message: &[u8],
    mut extensions: &[u8],
    locate_sni: bool,
    positions: &mut TlsExtensionPositions,
) -> Option<Option<ClientHelloSni>> {
    let mut sni = None;
    while !extensions.is_empty() {
        let offset = field_start(message, extensions)?;
        let kind = extensions.try_get_u16().ok()?;
        let len = extensions.try_get_u16().ok()?;
        let extension_data = take(&mut extensions, usize::from(len))?;
        positions.record(kind, offset);
        if locate_sni && kind == 0 {
            sni = locate_client_hello_sni(message, extension_data);
            if positions.is_empty() {
                break;
            }
        }
    }
    Some(sni)
}

fn hostname(mut extension_data: &[u8]) -> Option<&[u8]> {
    let list_len = extension_data.try_get_u16().ok()?;
    let mut list = take(&mut extension_data, usize::from(list_len))?;
    if list.try_get_u8().ok()? != 0 {
        return None;
    }
    let name_len = list.try_get_u16().ok()?;
    let name = take(&mut list, usize::from(name_len))?;
    (!name.is_empty()).then_some(name)
}

fn take<'a>(input: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (value, rest) = input.split_at_checked(count)?;
    *input = rest;
    Some(value)
}

#[cfg(test)]
mod tests;
