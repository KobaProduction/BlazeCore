use aws_lc_rs::digest::{Context, SHA256};

use super::{
    DTLS_HANDSHAKE_HEADER_LEN, DtlsClientHelloFields, MAX_DTLS_REPEAT_BYTES, dtls_byte_vector,
    dtls_client_hello_fields, dtls_legacy_version, dtls_record,
};

pub(crate) type DtlsIdentity = [u8; 32];
const MAX_RECORDS: usize = 4;
type FlightPreview = ([Span; MAX_RECORDS], usize, usize);

pub(crate) enum DtlsClientHelloStart<'a> {
    Complete(DtlsClientHello<'a>),
    Assembled(Option<DtlsIdentity>),
    Fragmented(DtlsClientHelloFlight),
}

pub(crate) enum DtlsClientHelloProgress<'a> {
    Duplicate,
    Incomplete,
    Complete(DtlsClientHello<'a>),
}

pub(crate) struct DtlsClientHello<'a> {
    fields: DtlsClientHelloFields<'a>,
}

impl<'a> DtlsClientHello<'a> {
    fn validate(body: &'a [u8], check: Option<DtlsCookieCheck<'_>>) -> Option<Self> {
        let fields = dtls_client_hello_fields(body)?;
        let hello = Self { fields };
        let matches = match check {
            None => hello.fields.cookie.is_empty(),
            Some(check) => {
                hello.fields.cookie == check.cookie && &hello.identity() == check.identity
            }
        };
        matches.then_some(hello)
    }

    pub(crate) fn identity(&self) -> DtlsIdentity {
        let mut digest = Context::new(&SHA256);
        digest.update(self.fields.before_cookie);
        digest.update(self.fields.after_cookie);
        digest.finish().as_ref().try_into().expect("SHA-256 length")
    }
}

#[derive(Clone, Copy)]
pub(crate) struct DtlsCookieCheck<'a> {
    pub(crate) cookie: &'a [u8],
    pub(crate) identity: &'a DtlsIdentity,
    pub(crate) floor: u64,
}

pub(crate) struct DtlsClientHelloFlight {
    version: u8,
    message_sequence: u16,
    body: Vec<u8>,
    covered: usize,
    records: [Span; MAX_RECORDS],
    count: usize,
}

#[derive(Clone, Copy, Default)]
struct Span {
    number: u64,
    start: u16,
    end: u16,
}

impl Span {
    fn range(self) -> std::ops::Range<usize> {
        usize::from(self.start)..usize::from(self.end)
    }
}

impl DtlsClientHelloFlight {
    pub(crate) fn start(packet: &[u8], allow_fragments: bool) -> Option<DtlsClientHelloStart<'_>> {
        Self::start_packet(packet, None, allow_fragments)
    }

    pub(crate) fn start_cookie<'a>(
        packet: &'a [u8],
        check: DtlsCookieCheck<'_>,
        allow_fragments: bool,
    ) -> Option<DtlsClientHelloStart<'a>> {
        Self::start_packet(packet, Some(check), allow_fragments)
    }

    fn start_packet<'a>(
        packet: &'a [u8],
        check: Option<DtlsCookieCheck<'_>>,
        allow_fragments: bool,
    ) -> Option<DtlsClientHelloStart<'a>> {
        let message_sequence = u16::from(check.is_some());
        let (first, rest) = Fragment::parse_prefix(packet)?;
        if !first.matches_flight(message_sequence, check) {
            return None;
        }
        if rest.is_empty() && first.body.len() == first.total {
            return DtlsClientHello::validate(first.body, check)
                .map(DtlsClientHelloStart::Complete);
        }
        if !allow_fragments {
            return None;
        }
        let records = Fragments::collect(first, rest)?;
        Self::assemble(first, message_sequence, records, check)
    }
    fn assemble<'a>(
        first: Fragment<'a>,
        message_sequence: u16,
        records: Fragments<'a>,
        check: Option<DtlsCookieCheck<'_>>,
    ) -> Option<DtlsClientHelloStart<'a>> {
        let mut flight = Self {
            version: first.version,
            message_sequence,
            body: vec![0; first.total],
            covered: 0,
            records: [Span::default(); MAX_RECORDS],
            count: 0,
        };
        match flight.push_records(records.as_slice(), check)? {
            DtlsClientHelloProgress::Incomplete => Some(DtlsClientHelloStart::Fragmented(flight)),
            DtlsClientHelloProgress::Complete(hello) => Some(DtlsClientHelloStart::Assembled(
                check.is_none().then(|| hello.identity()),
            )),
            DtlsClientHelloProgress::Duplicate => None,
        }
    }

    /// Validates the complete message before the caller can emit any copies.
    pub(crate) fn push(
        &mut self,
        packet: &[u8],
        check: Option<DtlsCookieCheck<'_>>,
    ) -> Option<DtlsClientHelloProgress<'_>> {
        let (first, rest) = Fragment::parse_prefix(packet)?;
        if rest.is_empty() {
            return self.push_records(&[first], check);
        }
        let records = Fragments::collect(first, rest)?;
        self.push_records(records.as_slice(), check)
    }

    fn push_records(
        &mut self,
        fragments: &[Fragment<'_>],
        check: Option<DtlsCookieCheck<'_>>,
    ) -> Option<DtlsClientHelloProgress<'_>> {
        let (records, count, covered) = self.preview(fragments, check)?;
        if count == self.count {
            return Some(DtlsClientHelloProgress::Duplicate);
        }
        if count - self.count != fragments.len() {
            return None;
        }
        let complete = covered == self.body.len();
        if complete {
            Self::validate_floor(&records[..count], check)?;
        }
        let progress = Self::stage(&mut self.body, fragments, complete, check)?;
        self.records = records;
        self.count = count;
        self.covered = covered;
        Some(progress)
    }
    fn stage<'a>(
        body: &'a mut [u8],
        fragments: &[Fragment<'_>],
        complete: bool,
        check: Option<DtlsCookieCheck<'_>>,
    ) -> Option<DtlsClientHelloProgress<'a>> {
        // These ranges were uncovered. A failed body validation leaves them
        // uncommitted, so they must be overwritten before they can be read.
        for fragment in fragments {
            body[fragment.range()].copy_from_slice(fragment.body);
        }
        let progress = if complete {
            DtlsClientHelloProgress::Complete(DtlsClientHello::validate(body, check)?)
        } else {
            DtlsClientHelloProgress::Incomplete
        };
        Some(progress)
    }
    fn preview(
        &self,
        fragments: &[Fragment<'_>],
        check: Option<DtlsCookieCheck<'_>>,
    ) -> Option<FlightPreview> {
        let mut records = self.records;
        let mut count = self.count;
        let mut covered = self.covered;
        for &fragment in fragments {
            self.check_fragment(fragment, check)?;
            if self.check_duplicate(fragment)? {
                continue;
            }
            insert_span(&mut records, count, fragment)?;
            count += 1;
            covered += fragment.body.len();
        }
        Some((records, count, covered))
    }
    fn validate_floor(records: &[Span], check: Option<DtlsCookieCheck<'_>>) -> Option<()> {
        if check.is_some_and(|check| records.iter().any(|span| span.number <= check.floor)) {
            return None;
        }
        Some(())
    }
    fn check_fragment(
        &self,
        fragment: Fragment<'_>,
        check: Option<DtlsCookieCheck<'_>>,
    ) -> Option<()> {
        (fragment.version == self.version
            && fragment.total == self.body.len()
            && fragment.matches_flight(self.message_sequence, check))
        .then_some(())
    }

    fn check_duplicate(&self, fragment: Fragment<'_>) -> Option<bool> {
        let Some(span) = self.records[..self.count]
            .iter()
            .find(|span| span.number == fragment.sequence)
        else {
            return Some(false);
        };
        let range = fragment.range();
        (span.range() == range && self.body.get(range) == Some(fragment.body)).then_some(true)
    }
}

fn insert_span(
    records: &mut [Span; MAX_RECORDS],
    count: usize,
    fragment: Fragment<'_>,
) -> Option<()> {
    let range = fragment.range();
    if records[..count].iter().any(|span| {
        let previous = span.range();
        span.number == fragment.sequence
            || (previous.start < range.end && range.start < previous.end)
    }) {
        return None;
    }
    *records.get_mut(count)? = Span {
        number: fragment.sequence,
        start: range.start as u16,
        end: range.end as u16,
    };
    Some(())
}

pub(crate) struct DtlsHelloVerify<'a> {
    pub(crate) record_number: u64,
    record_version: u8,
    server_version: u8,
    cookie: &'a [u8],
}

impl<'a> DtlsHelloVerify<'a> {
    pub(crate) fn parse(packet: &'a [u8]) -> Option<Self> {
        let (fragment, rest) = Fragment::parse_prefix(packet)?;
        if !rest.is_empty()
            || fragment.kind != 3
            || fragment.message_sequence != 0
            || fragment.body.len() != fragment.total
        {
            return None;
        }
        let (version, rest) = fragment.body.split_first_chunk::<2>()?;
        let (cookie, tail) = dtls_byte_vector(rest)?;
        if !dtls_legacy_version(version) || cookie.is_empty() || !tail.is_empty() {
            return None;
        }
        Some(Self {
            record_number: fragment.sequence,
            record_version: fragment.version,
            server_version: version[1],
            cookie,
        })
    }

    pub(crate) fn into_challenge(self) -> DtlsCookieChallenge {
        DtlsCookieChallenge {
            record_number: self.record_number,
            record_version: self.record_version,
            server_version: self.server_version,
            cookie: self.cookie.into(),
        }
    }
}

pub(crate) struct DtlsCookieChallenge {
    record_number: u64,
    record_version: u8,
    server_version: u8,
    pub(crate) cookie: Box<[u8]>,
}

impl DtlsCookieChallenge {
    pub(crate) fn matches(&self, verify: &DtlsHelloVerify<'_>) -> bool {
        self.record_number == verify.record_number
            && self.record_version == verify.record_version
            && self.server_version == verify.server_version
            && self.cookie.as_ref() == verify.cookie
    }
}

#[derive(Clone, Copy)]
struct Fragment<'a> {
    version: u8,
    sequence: u64,
    kind: u8,
    message_sequence: u16,
    total: usize,
    offset: usize,
    body: &'a [u8],
    encoded: &'a [u8],
}

impl<'a> Fragment<'a> {
    fn matches_cold_anchor(&self) -> bool {
        (self.sequence == 0) == (self.offset == 0)
    }

    fn matches_flight(&self, message_sequence: u16, check: Option<DtlsCookieCheck<'_>>) -> bool {
        self.kind == 1
            && self.message_sequence == message_sequence
            && match check {
                None => self.matches_cold_anchor(),
                Some(check) => self.sequence > check.floor,
            }
    }

    fn range(&self) -> std::ops::Range<usize> {
        self.offset..self.offset + self.body.len()
    }

    fn parse_prefix(packet: &'a [u8]) -> Option<(Self, &'a [u8])> {
        if packet.len() > MAX_DTLS_REPEAT_BYTES {
            return None;
        }
        let (record, handshake, rest) = dtls_record(packet)?;
        if record[0] != 22 || record[3..5] != [0; 2] {
            return None;
        }
        let fragment = Self::decode(record, handshake, &packet[..packet.len() - rest.len()])?;
        Some((fragment, rest))
    }
    fn validate_length(total: usize, offset: usize, length: usize, declared: usize) -> Option<()> {
        (total <= MAX_DTLS_REPEAT_BYTES
            && length != 0
            && length == declared
            && offset + length <= total)
            .then_some(())
    }
    fn decode(record: &[u8], handshake: &'a [u8], encoded: &'a [u8]) -> Option<Self> {
        let (header, body) = handshake.split_first_chunk::<DTLS_HANDSHAKE_HEADER_LEN>()?;
        let total = uint24(&header[1..4]);
        let offset = uint24(&header[6..9]);
        Self::validate_length(total, offset, body.len(), uint24(&header[9..12]))?;
        Some(Self {
            version: record[2],
            sequence: u64::from_be_bytes([
                0, 0, record[5], record[6], record[7], record[8], record[9], record[10],
            ]),
            kind: header[0],
            message_sequence: u16::from_be_bytes([header[4], header[5]]),
            total,
            offset,
            body,
            encoded,
        })
    }
}

struct Fragments<'a> {
    records: [Fragment<'a>; MAX_RECORDS],
    count: usize,
}

impl<'a> Fragments<'a> {
    fn collect(first: Fragment<'a>, mut rest: &'a [u8]) -> Option<Self> {
        let mut batch = Self {
            records: [first; MAX_RECORDS],
            count: 1,
        };
        while !rest.is_empty() {
            let (record, tail) = Fragment::parse_prefix(rest)?;
            if batch
                .as_slice()
                .iter()
                .any(|old| old.sequence == record.sequence)
            {
                return None;
            }
            *batch.records.get_mut(batch.count)? = record;
            batch.count += 1;
            rest = tail;
        }
        Some(batch)
    }

    fn validate_cold(&self) -> Option<()> {
        if self
            .as_slice()
            .iter()
            .any(|record| record.kind != 1 || record.message_sequence != 0)
        {
            return None;
        }
        Some(())
    }
    fn as_slice(&self) -> &[Fragment<'a>] {
        &self.records[..self.count]
    }
}

pub(crate) struct DtlsColdRecord<'a> {
    pub(crate) number: u64,
    pub(crate) bytes: &'a [u8],
    pub(crate) identity: Option<DtlsIdentity>,
}

/// Exposes record evidence without retaining original bytes past the completed flight.
pub(crate) fn dtls_cold_records(packet: &[u8]) -> Option<impl Iterator<Item = DtlsColdRecord<'_>>> {
    let (first, rest) = Fragment::parse_prefix(packet)?;
    let batch = Fragments::collect(first, rest)?;
    batch.validate_cold()?;
    let identity = if first.body.len() == first.total {
        if batch.count != 1 {
            return None;
        }
        Some(DtlsClientHello::validate(first.body, None)?.identity())
    } else {
        None
    };
    Some(cold_records(batch, identity))
}
fn cold_records(
    batch: Fragments<'_>,
    identity: Option<DtlsIdentity>,
) -> impl Iterator<Item = DtlsColdRecord<'_>> {
    batch
        .records
        .into_iter()
        .take(batch.count)
        .map(move |record| DtlsColdRecord {
            number: record.sequence,
            bytes: record.encoded,
            identity,
        })
}

fn uint24(bytes: &[u8]) -> usize {
    u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]) as usize
}

#[cfg(test)]
#[path = "dtls_flight_tests.rs"]
mod tests;
