use super::{DnsLabelIndex, HostnameMarker, HostnameSplitPoint, HttpHostCase, TlsHelloFields};
use core::num::{NonZeroU16, NonZeroU32};
use core::ops::Range;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpPreparation {
    TlsRecordSplit(TlsRecordPlan),
    TlsClientHelloCoalesce,
    TlsClientHelloRecordVersion(TlsRecordVersion),
    HttpHostCase(HttpHostCase),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpWritePlan {
    Absolute(AbsoluteWritePlan),
    Hostname(HostnameWritePlan),
    ClientHelloChunk(ClientHelloChunkPlan),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamStrategy {
    TlsRecordSplit(TlsRecordPlan),
    TlsClientHelloCoalesce,
    TlsClientHelloRecordVersion(TlsRecordVersion),
    TcpWriteSplit(AbsoluteWritePlan),
    TcpHostnameSplit(HostnameWritePlan),
    TcpClientHelloChunk(ClientHelloChunkPlan),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsRecordVersion {
    Tls10,
    Tls12,
}

pub const MAX_TLS_PLAINTEXT_BYTES: u16 = 16_384;
pub const MAX_SPLIT_BOUNDARIES: usize = 8;
pub const MAX_INTER_WRITE_DELAY_MS: u16 = 100;
pub const TLS_EXTENSION_MARKER_PREFIX: &str = "tls_extension_start:";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InterWriteDelay([u8; MAX_SPLIT_BOUNDARIES]);

impl InterWriteDelay {
    pub fn from_millis(milliseconds: u16) -> Option<Self> {
        (milliseconds <= MAX_INTER_WRITE_DELAY_MS)
            .then_some(Self([milliseconds as u8; MAX_SPLIT_BOUNDARIES]))
    }

    pub fn from_sequence(milliseconds: &[u16]) -> Option<Self> {
        if !(1..=MAX_SPLIT_BOUNDARIES).contains(&milliseconds.len()) {
            return None;
        }
        let mut delays = Self::default();
        for (delay, &value) in delays.0.iter_mut().zip(milliseconds) {
            if value > MAX_INTER_WRITE_DELAY_MS {
                return None;
            }
            *delay = value as u8;
        }
        Some(delays)
    }

    pub fn at_boundary(self, index: usize) -> u8 {
        self.0[index]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbsoluteWritePlan {
    boundaries: WriteBoundaries,
    inter_write_delay: InterWriteDelay,
}

impl AbsoluteWritePlan {
    pub fn new(boundaries: WriteBoundaries, inter_write_delay_ms: u16) -> Option<Self> {
        InterWriteDelay::from_millis(inter_write_delay_ms)
            .map(|delay| Self::with_delays(boundaries, delay))
    }

    pub fn with_delays(boundaries: WriteBoundaries, inter_write_delay: InterWriteDelay) -> Self {
        Self {
            boundaries,
            inter_write_delay,
        }
    }

    pub fn boundaries(self) -> WriteBoundaries {
        self.boundaries
    }

    pub fn inter_write_delay(self) -> InterWriteDelay {
        self.inter_write_delay
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientHelloChunkPlan {
    chunk_bytes: NonZeroU16,
    inter_write_delay: InterWriteDelay,
}

impl ClientHelloChunkPlan {
    pub fn new(chunk_bytes: NonZeroU16, inter_write_delay: InterWriteDelay) -> Self {
        Self {
            chunk_bytes,
            inter_write_delay,
        }
    }

    pub fn chunk_bytes(self) -> NonZeroU16 {
        self.chunk_bytes
    }

    pub fn inter_write_delay(self) -> InterWriteDelay {
        self.inter_write_delay
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRecordPlan {
    absolute: Option<TlsRecordBoundaries>,
    sni_split: HostnameMarkers,
    record_version: Option<TlsRecordVersion>,
    client_hello_chunk_bytes: Option<NonZeroU16>,
}

impl TlsRecordPlan {
    pub const MAX_CLIENT_HELLO_CHUNK_BYTES: u16 = MAX_TLS_PLAINTEXT_BYTES - 1;

    pub fn new(absolute: Option<TlsRecordBoundaries>, markers: &[HostnameMarker]) -> Option<Self> {
        if markers.iter().any(|marker| marker.is_http_only()) {
            return None;
        }
        let count = absolute.map_or(0, |boundaries| boundaries.offsets().len());
        let sni_split = HostnameMarkers::new(markers, count)?;
        let absolute = if markers.is_empty() {
            Some(absolute.unwrap_or_default())
        } else {
            absolute
        };
        Some(Self {
            absolute,
            sni_split,
            record_version: None,
            client_hello_chunk_bytes: None,
        })
    }

    pub fn for_client_hello_chunks(chunk_bytes: NonZeroU16) -> Option<Self> {
        (chunk_bytes.get() <= Self::MAX_CLIENT_HELLO_CHUNK_BYTES).then_some(Self {
            absolute: None,
            sni_split: HostnameMarkers::new(&[], 0).unwrap(),
            record_version: None,
            client_hello_chunk_bytes: Some(chunk_bytes),
        })
    }

    pub fn client_hello_chunk_bytes(self) -> Option<NonZeroU16> {
        self.client_hello_chunk_bytes
    }

    pub fn with_record_version(mut self, record_version: Option<TlsRecordVersion>) -> Self {
        self.record_version = record_version;
        self
    }

    pub fn record_version(self) -> Option<TlsRecordVersion> {
        self.record_version
    }

    pub fn uses_tls_markers(self) -> bool {
        !self.sni_split.as_slice().is_empty()
    }

    pub fn needs_sni_fields(self) -> bool {
        self.sni_split
            .as_slice()
            .iter()
            .any(|marker| marker.needs_sni_fields())
    }

    pub fn uses_client_hello_boundaries(self) -> bool {
        self.sni_split
            .as_slice()
            .iter()
            .any(|marker| marker.is_client_hello_boundary())
    }

    pub fn needs_client_hello_fields(self) -> bool {
        self.sni_split
            .as_slice()
            .iter()
            .any(|marker| marker.needs_client_hello_fields())
    }

    pub fn tls_extension_ids(&self) -> impl Iterator<Item = u16> + '_ {
        self.sni_split.tls_extension_ids()
    }

    pub fn dns_label_indices(&self) -> impl Iterator<Item = DnsLabelIndex> + '_ {
        self.sni_split.dns_label_indices()
    }

    pub fn markers(&self) -> impl Iterator<Item = HostnameMarker> + '_ {
        self.sni_split.as_slice().iter().copied()
    }

    pub fn sni_positions(
        &self,
        range: Range<usize>,
        extension_data_start: usize,
        hello_end: usize,
    ) -> impl Iterator<Item = usize> + '_ {
        self.tls_positions(Some((range, extension_data_start)), hello_end)
    }

    pub fn tls_positions(
        &self,
        sni: Option<(Range<usize>, usize)>,
        hello_end: usize,
    ) -> impl Iterator<Item = usize> + '_ {
        self.tls_positions_with_fields(sni, hello_end, TlsHelloFields::default())
    }

    pub fn tls_positions_with_fields(
        &self,
        sni: Option<(Range<usize>, usize)>,
        hello_end: usize,
        fields: TlsHelloFields,
    ) -> impl Iterator<Item = usize> + '_ {
        self.tls_positions_with_extensions(sni, hello_end, fields, |_| None)
    }

    pub fn tls_positions_with_extensions<'a>(
        &'a self,
        sni: Option<(Range<usize>, usize)>,
        hello_end: usize,
        fields: TlsHelloFields,
        extension_offset: impl Fn(u16) -> Option<usize> + 'a,
    ) -> impl Iterator<Item = usize> + 'a {
        self.sni_split.as_slice().iter().filter_map(move |marker| {
            marker.tls_offset_with_extensions(sni.clone(), hello_end, fields, &extension_offset)
        })
    }

    pub fn resolve(self, first_record_offsets: &[u16]) -> Option<TlsRecordBoundaries> {
        let mut boundaries = self
            .absolute
            .map_or(WriteBoundaries::EMPTY, |boundaries| boundaries.0);
        let max_count = if self.client_hello_chunk_bytes.is_some() {
            MAX_SPLIT_BOUNDARIES
        } else {
            boundaries.offsets().len() + self.sni_split.as_slice().len()
        };
        for &offset in first_record_offsets {
            if boundaries.offsets().len() == max_count {
                break;
            }
            if (1..MAX_TLS_PLAINTEXT_BYTES).contains(&offset) {
                boundaries.insert(u32::from(offset));
            }
        }
        (boundaries.count != 0).then_some(TlsRecordBoundaries(boundaries))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostnameMarkers {
    points: [HostnameMarker; MAX_SPLIT_BOUNDARIES],
    count: u8,
}

impl HostnameMarkers {
    fn new(points: &[HostnameMarker], absolute_count: usize) -> Option<Self> {
        if points.len().checked_add(absolute_count)? > MAX_SPLIT_BOUNDARIES
            || points
                .iter()
                .enumerate()
                .any(|(index, point)| points[..index].contains(point))
        {
            return None;
        }
        let mut configured =
            [HostnameMarker::new(HostnameSplitPoint::Start, 0); MAX_SPLIT_BOUNDARIES];
        configured[..points.len()].copy_from_slice(points);
        Some(Self {
            points: configured,
            count: points.len() as u8,
        })
    }

    fn as_slice(&self) -> &[HostnameMarker] {
        &self.points[..usize::from(self.count)]
    }

    fn tls_extension_ids(&self) -> impl Iterator<Item = u16> + '_ {
        self.as_slice()
            .iter()
            .filter_map(|marker| match marker.point {
                HostnameSplitPoint::TlsExtensionStart(id) => Some(id),
                _ => None,
            })
    }

    fn dns_label_indices(&self) -> impl Iterator<Item = DnsLabelIndex> + '_ {
        self.as_slice()
            .iter()
            .filter_map(|marker| marker.dns_label_index())
    }
}

/// TCP write boundaries specified relative to a hostname or as absolute offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostnameWritePlan {
    points: HostnameMarkers,
    absolute: WriteBoundaries,
    inter_write_delay: InterWriteDelay,
}

impl HostnameWritePlan {
    pub fn new(points: &[HostnameMarker], write_offsets: &[NonZeroU16]) -> Option<Self> {
        if points.is_empty() {
            return None;
        }
        let points = HostnameMarkers::new(points, write_offsets.len())?;
        let absolute = match write_offsets.split_first() {
            Some((&first, additional)) => WriteBoundaries::new(first, additional)?,
            None => WriteBoundaries::EMPTY,
        };
        Some(Self {
            points,
            absolute,
            inter_write_delay: InterWriteDelay::default(),
        })
    }

    pub fn with_inter_write_delay(mut self, delay: InterWriteDelay) -> Self {
        self.inter_write_delay = delay;
        self
    }

    pub fn inter_write_delay(self) -> InterWriteDelay {
        self.inter_write_delay
    }

    pub fn uses_client_hello_boundaries(self) -> bool {
        self.points
            .as_slice()
            .iter()
            .any(|marker| marker.is_client_hello_boundary())
    }

    pub fn needs_sni_fields(self) -> bool {
        self.points
            .as_slice()
            .iter()
            .any(|marker| marker.needs_sni_fields())
    }

    pub fn needs_client_hello_fields(self) -> bool {
        self.points
            .as_slice()
            .iter()
            .any(|marker| marker.needs_client_hello_fields())
    }

    pub fn tls_extension_ids(&self) -> impl Iterator<Item = u16> + '_ {
        self.points.tls_extension_ids()
    }

    pub fn dns_label_indices(&self) -> impl Iterator<Item = DnsLabelIndex> + '_ {
        self.points.dns_label_indices()
    }

    pub fn resolve(
        self,
        mut position: impl FnMut(HostnameMarker) -> Option<NonZeroU32>,
    ) -> Option<WriteBoundaries> {
        let mut boundaries = self.absolute;
        for &point in self.points.as_slice() {
            if let Some(offset) = position(point) {
                boundaries.insert(offset.get());
            }
        }
        (boundaries.count != 0).then_some(boundaries)
    }
}

/// Increasing offsets within the payload of the first plaintext TLS record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRecordBoundaries(WriteBoundaries);

impl TlsRecordBoundaries {
    pub fn new(offsets: &[NonZeroU16]) -> Option<Self> {
        let (&first, additional) = offsets.split_first()?;
        if offsets.last()?.get() >= MAX_TLS_PLAINTEXT_BYTES {
            return None;
        }
        WriteBoundaries::new(first, additional).map(Self)
    }

    pub fn offsets(&self) -> &[u32] {
        self.0.offsets()
    }
}

impl Default for TlsRecordBoundaries {
    fn default() -> Self {
        let mut offsets = [0; MAX_SPLIT_BOUNDARIES];
        offsets[0] = 4;
        Self(WriteBoundaries { offsets, count: 1 })
    }
}

/// Increasing offsets from the start of the outbound byte stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteBoundaries {
    offsets: [u32; MAX_SPLIT_BOUNDARIES],
    count: u8,
}

impl WriteBoundaries {
    const EMPTY: Self = Self {
        offsets: [0; MAX_SPLIT_BOUNDARIES],
        count: 0,
    };

    pub fn new(first: NonZeroU16, additional: &[NonZeroU16]) -> Option<Self> {
        if additional.len() >= MAX_SPLIT_BOUNDARIES {
            return None;
        }
        let mut offsets = [0; MAX_SPLIT_BOUNDARIES];
        offsets[0] = u32::from(first.get());
        for (index, offset) in additional.iter().enumerate() {
            let offset = u32::from(offset.get());
            if offset <= offsets[index] {
                return None;
            }
            offsets[index + 1] = offset;
        }
        Some(Self {
            offsets,
            count: (additional.len() + 1) as u8,
        })
    }

    pub fn chunked_before(chunk_bytes: NonZeroU16, end: usize) -> Option<Self> {
        let chunk = usize::from(chunk_bytes.get());
        let mut boundaries = Self::EMPTY;
        for (index, boundary) in boundaries.offsets.iter_mut().enumerate() {
            let offset = (index + 1) * chunk;
            if offset >= end {
                break;
            }
            *boundary = offset as u32;
            boundaries.count += 1;
        }
        (boundaries.count != 0).then_some(boundaries)
    }

    pub fn offsets(&self) -> &[u32] {
        &self.offsets[..usize::from(self.count)]
    }

    fn insert(&mut self, offset: u32) {
        if let Err(index) = self.offsets().binary_search(&offset) {
            self.offsets
                .copy_within(index..usize::from(self.count), index + 1);
            self.offsets[index] = offset;
            self.count += 1;
        }
    }
}
