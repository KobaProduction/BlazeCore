use super::*;
use blazecore_domain::anti_dpi::TlsRecordVersion;
struct Plan {
    strategy: Strategy,
    hostname: Option<HostnameWritePlan>,
    records: Option<TlsRecordPlan>,
    chunk: Option<NonZeroU16>,
    version: Option<TlsRecordVersion>,
}
pub(crate) fn prepare_tcp_splits(
    strategy: Strategy,
    prefix: Option<TcpPrefix<'_>>,
    direct: bool,
) -> PreparedSplits {
    let plan = Plan {
        strategy,
        hostname: direct.then(|| strategy.hostname_write_plan()).flatten(),
        records: strategy.tls_record_plan(),
        chunk: direct.then(|| strategy.client_hello_chunk()).flatten(),
        version: direct
            .then(|| strategy.client_hello_record_version())
            .flatten(),
    };
    let Some(prefix) = prefix else {
        return plan.unbuffered();
    };
    plan.prepare(prefix, direct)
}
impl Plan {
    fn unbuffered(&self) -> PreparedSplits {
        let tls_records = self.records.and_then(|plan| plan.resolve(&[]));
        PreparedSplits {
            tls_records,
            write: self.hostname.and_then(|plan| plan.resolve(|_| None)),
            preparation: tls_preparation_status(None, tls_records.as_ref()),
        }
    }
    fn inspect(&self, bytes: &[u8], validated: ValidatedTls) -> Option<TlsSplitPoints> {
        let needs_end = self.chunk.is_some()
            || self.version.is_some()
            || self
                .records
                .and_then(TlsRecordPlan::client_hello_chunk_bytes)
                .is_some();
        TlsSplitPoints::inspect(bytes, validated, self.hostname, self.records, needs_end)
    }
    fn prepare(&self, mut prefix: TcpPrefix<'_>, direct: bool) -> PreparedSplits {
        let bytes = &mut *prefix.bytes;
        let mut changed = direct
            && prefix.tls.is_some()
            && self.strategy.coalesces_client_hello()
            && coalesce_client_hello(bytes);
        let points = prefix
            .tls
            .and_then(|validated| self.inspect(bytes, validated));
        let hello_end = points.as_ref().map(|points| points.hello_end);
        // Validate the original record length before any cut and let derived headers inherit its version.
        changed |= self
            .version
            .zip(hello_end)
            .is_some_and(|(version, end)| rewrite_client_hello_record_version(bytes, end, version));
        let layout = self.cut(bytes, points);
        changed |= layout.inserted_record_headers != 0;
        self.finish(&mut prefix, layout, changed)
    }
    fn cut(&self, bytes: &mut Vec<u8>, points: Option<TlsSplitPoints>) -> Layout {
        let original_len = bytes.len();
        let tls_records = self
            .records
            .and_then(|plan| prepare_tls_marker_splits(bytes, plan, points.as_ref()));
        let inserted_record_headers = (bytes.len() - original_len) / TLS_RECORD_HEADER;
        Layout {
            points,
            tls_records,
            inserted_record_headers,
        }
    }
    fn finish(
        &self,
        prefix: &mut TcpPrefix<'_>,
        layout: Layout,
        mut changed: bool,
    ) -> PreparedSplits {
        changed |= self
            .strategy
            .http_host_case()
            .zip(prefix.http_head_fields.as_mut())
            .is_some_and(|(settings, fields)| rewrite_http_host(prefix.bytes, fields, settings));
        let write = layout.boundaries(self, prefix);
        let tls_records = layout.tls_records;
        let preparation = if changed {
            PreparationStatus::Prepared
        } else {
            tls_preparation_status(Some(prefix.bytes), tls_records.as_ref())
        };
        PreparedSplits {
            tls_records,
            write,
            preparation,
        }
    }
}

struct Layout {
    points: Option<TlsSplitPoints>,
    tls_records: Option<TlsRecordBoundaries>,
    inserted_record_headers: usize,
}
impl Layout {
    fn boundaries(&self, plan: &Plan, prefix: &TcpPrefix<'_>) -> Option<WriteBoundaries> {
        let records = self.tls_records.as_ref();
        let points = self.points.as_ref();
        if let Some(chunk) = plan.chunk {
            return resolve_client_hello_chunks(
                chunk,
                prefix.bytes,
                points?.hello_end,
                records,
                self.inserted_record_headers,
            );
        }
        resolve_hostname_write(
            plan.hostname?,
            prefix.bytes,
            prefix.http_head_fields.as_ref(),
            points,
            records,
            self.inserted_record_headers,
        )
    }
}

pub(super) struct TlsSplitPoints {
    pub(super) hello_end: usize,
    pub(super) sni: Option<ClientHelloSni>,
    pub(super) fields: TlsHelloFields,
    pub(super) extensions: Option<TlsExtensionPositions>,
    pub(super) labels: TlsDnsLabelPositions,
}

impl TlsSplitPoints {
    fn inspect(
        bytes: &[u8],
        tls: ValidatedTls,
        hostname: Option<HostnameWritePlan>,
        records: Option<TlsRecordPlan>,
        needs_hello_end: bool,
    ) -> Option<Self> {
        let needs_sni = tls == ValidatedTls::WithSni
            && (hostname.is_some_and(HostnameWritePlan::needs_sni_fields)
                || records.is_some_and(TlsRecordPlan::needs_sni_fields));
        let needs_fields = hostname.is_some_and(HostnameWritePlan::needs_client_hello_fields)
            || records.is_some_and(TlsRecordPlan::needs_client_hello_fields);
        if (needs_sni || needs_fields)
            && let Some(points) = Self::layout(bytes, needs_sni, hostname, records)
            && (needs_fields || points.sni.is_some())
        {
            return Some(points);
        }
        Self::end_only(bytes, hostname, records, needs_hello_end)
    }

    fn end_only(
        bytes: &[u8],
        hostname: Option<HostnameWritePlan>,
        records: Option<TlsRecordPlan>,
        needs_hello_end: bool,
    ) -> Option<Self> {
        let needs_hello_end = needs_hello_end
            || hostname.is_some_and(HostnameWritePlan::uses_client_hello_boundaries)
            || records.is_some_and(TlsRecordPlan::uses_client_hello_boundaries);
        Some(Self {
            hello_end: needs_hello_end.then(|| client_hello_end(bytes)).flatten()?,
            sni: None,
            fields: TlsHelloFields::default(),
            extensions: None,
            labels: TlsDnsLabelPositions::default(),
        })
    }
    fn layout(
        bytes: &[u8],
        needs_sni: bool,
        hostname: Option<HostnameWritePlan>,
        records: Option<TlsRecordPlan>,
    ) -> Option<Self> {
        let ids = hostname
            .iter()
            .flat_map(HostnameWritePlan::tls_extension_ids)
            .chain(records.iter().flat_map(TlsRecordPlan::tls_extension_ids));
        let mut extensions = TlsExtensionPositions::new(ids);
        let indices = hostname
            .iter()
            .flat_map(HostnameWritePlan::dns_label_indices)
            .chain(records.iter().flat_map(TlsRecordPlan::dns_label_indices));
        let mut labels = TlsDnsLabelPositions::new(indices);
        let layout = client_hello_layout(bytes, needs_sni, &mut extensions, &mut labels)?;

        Some(Self {
            hello_end: layout.hello_end,
            sni: layout.sni,
            fields: layout.fields,
            extensions: Some(extensions),
            labels,
        })
    }

    fn extension_offset(&self, id: u16) -> Option<usize> {
        self.extensions.as_ref()?.get(id)
    }

    fn sni_fields(&self) -> Option<(std::ops::Range<usize>, usize)> {
        self.sni
            .as_ref()
            .map(|sni| (sni.hostname.clone(), sni.extension_data_start))
    }

    fn position(&self, marker: HostnameMarker) -> Option<usize> {
        if let Some(index) = marker.dns_label_index() {
            let hostname_start = self.sni.as_ref()?.hostname.start;
            let label = self.labels.get(index)?;
            return marker.dns_label_offset(
                hostname_start + label.start..hostname_start + label.end,
                self.hello_end,
            );
        }
        marker.tls_offset_with_extensions(self.sni_fields(), self.hello_end, self.fields, |id| {
            self.extension_offset(id)
        })
    }
}

fn tls_preparation_status(
    prefix: Option<&[u8]>,
    tls_records: Option<&TlsRecordBoundaries>,
) -> PreparationStatus {
    let Some(tls_records) = tls_records else {
        return PreparationStatus::NotApplicable;
    };
    let Some(prefix) = prefix else {
        return PreparationStatus::Deferred;
    };
    if !first_record_cuts(prefix, tls_records).is_empty() {
        return PreparationStatus::Prepared;
    }
    if prefix.len() < FIRST_RECORD_PREFIX && prefix.first().is_none_or(|&byte| byte == 0x16) {
        PreparationStatus::Deferred
    } else {
        PreparationStatus::NotApplicable
    }
}

fn resolve_client_hello_chunks(
    chunk_bytes: NonZeroU16,
    prefix: &[u8],
    end: usize,
    tls_records: Option<&TlsRecordBoundaries>,
    inserted_record_headers: usize,
) -> Option<WriteBoundaries> {
    let cuts = tls_records.map_or(&[][..], |bounds| first_record_cuts(prefix, bounds));
    let wire_end = prepared_tls_offset(prefix, end, cuts, inserted_record_headers)?;
    WriteBoundaries::chunked_before(chunk_bytes, wire_end)
}

pub(super) fn resolve_hostname_write(
    plan: HostnameWritePlan,
    prefix: &[u8],
    http_head_fields: Option<&HttpHeadFields>,
    tls_points: Option<&TlsSplitPoints>,
    tls_records: Option<&TlsRecordBoundaries>,
    inserted_record_headers: usize,
) -> Option<WriteBoundaries> {
    let cuts = tls_records.map_or(&[][..], |bounds| first_record_cuts(prefix, bounds));
    plan.resolve(|marker| {
        let offset = if let Some(fields) = http_head_fields {
            fields
                .write_position_in(prefix, marker)
                .filter(|&offset| offset <= prefix.len())?
        } else {
            let points = tls_points?;
            let position = points.position(marker)?;
            prepared_tls_offset(prefix, position, cuts, inserted_record_headers)?
        };
        NonZeroU32::new(u32::try_from(offset).ok()?)
    })
}

fn prepared_tls_offset(
    prefix: &[u8],
    position: usize,
    first_record_cuts: &[u32],
    inserted_record_headers: usize,
) -> Option<usize> {
    let offset = handshake_wire_offset(prefix, position, inserted_record_headers)?;
    let prior_cuts =
        first_record_cuts.partition_point(|&cut| TLS_RECORD_HEADER + (cut as usize) < offset);
    Some(offset + prior_cuts * TLS_RECORD_HEADER)
}

fn prepare_tls_marker_splits(
    prefix: &mut Vec<u8>,
    plan: TlsRecordPlan,
    tls_points: Option<&TlsSplitPoints>,
) -> Option<TlsRecordBoundaries> {
    let mut buffer = [HandshakeRecordPosition::default(); MAX_SPLIT_BOUNDARIES];
    let count = if let Some(chunk_bytes) = plan.client_hello_chunk_bytes() {
        client_hello_record_cuts(prefix, tls_points?.hello_end, chunk_bytes, &mut buffer)
    } else {
        let absolute = plan.resolve(&[]);
        let Some(points) = tls_points.filter(|points| {
            plan.uses_tls_markers()
                && (points.sni.is_some()
                    || plan.uses_client_hello_boundaries()
                    || plan.needs_client_hello_fields())
        }) else {
            return absolute;
        };
        collect_marker_record_cuts(prefix, &plan, points, absolute.as_ref(), &mut buffer)
    };
    apply_tls_record_cuts(prefix, plan, &mut buffer[..count])
}

fn collect_marker_record_cuts(
    prefix: &[u8],
    plan: &TlsRecordPlan,
    points: &TlsSplitPoints,
    absolute: Option<&TlsRecordBoundaries>,
    buffer: &mut [HandshakeRecordPosition; MAX_SPLIT_BOUNDARIES],
) -> usize {
    let positions = plan.markers().filter_map(|marker| points.position(marker));
    let cuts = positions
        .filter_map(|position| handshake_record_at(prefix, position))
        .chain(tiny_first_record_numeric_cuts(prefix, absolute));
    collect_record_cuts(cuts, buffer)
}

fn apply_tls_record_cuts(
    prefix: &mut Vec<u8>,
    plan: TlsRecordPlan,
    cuts: &mut [HandshakeRecordPosition],
) -> Option<TlsRecordBoundaries> {
    cuts.sort_unstable_by_key(|cut| (cut.header, cut.offset));
    // The stream splitter needs the first record to hold the four-byte handshake header.
    let streaming_count = cuts.partition_point(|cut| cut.header == 0 && cut.payload_len >= 4);
    let (streaming, buffered) = cuts.split_at(streaming_count);

    // Work back to front so every header and cut position still refers to the original prefix.
    prefix.reserve(buffered.len() * TLS_RECORD_HEADER);
    for &cut in buffered.iter().rev() {
        insert_record_header(prefix, cut);
    }
    let mut first_record_offsets = [0; MAX_SPLIT_BOUNDARIES];
    for (offset, cut) in first_record_offsets.iter_mut().zip(streaming) {
        *offset = cut.offset;
    }
    plan.resolve(&first_record_offsets[..streaming.len()])
}

fn collect_record_cuts(
    positions: impl Iterator<Item = HandshakeRecordPosition>,
    cuts: &mut [HandshakeRecordPosition; MAX_SPLIT_BOUNDARIES],
) -> usize {
    let mut count = 0;
    for cut in positions {
        if !cuts[..count].contains(&cut) {
            cuts[count] = cut;
            count += 1;
        }
    }
    count
}

fn tiny_first_record_numeric_cuts<'a>(
    prefix: &[u8],
    absolute: Option<&'a TlsRecordBoundaries>,
) -> impl Iterator<Item = HandshakeRecordPosition> + use<'a> {
    let first = handshake_record_at(prefix, 1).filter(|cut| cut.header == 0 && cut.payload_len < 4);
    absolute
        .into_iter()
        .flat_map(TlsRecordBoundaries::offsets)
        .filter_map(move |&offset| {
            let record = first?;
            (offset < u32::from(record.payload_len)).then_some(HandshakeRecordPosition {
                offset: offset as u16,
                ..record
            })
        })
}

fn insert_record_header(prefix: &mut Vec<u8>, cut: HandshakeRecordPosition) {
    let payload = cut.header + TLS_RECORD_HEADER;
    let mut next_header: [u8; TLS_RECORD_HEADER] = prefix[cut.header..payload].try_into().unwrap();
    // A previous cut in this record may have shortened the retained left fragment.
    let len = u16::from_be_bytes([next_header[3], next_header[4]]);
    next_header[3..].copy_from_slice(&(len - cut.offset).to_be_bytes());
    prefix[cut.header + 3..payload].copy_from_slice(&cut.offset.to_be_bytes());
    let position = payload + usize::from(cut.offset);
    drop(prefix.splice(position..position, next_header));
}

pub(super) fn rewrite_http_host(
    prefix: &mut Vec<u8>,
    fields: &mut HttpHeadFields,
    settings: HttpHostCase,
) -> bool {
    let Some([name, domain]) = fields.parts_mut(prefix) else {
        return false;
    };
    let mut changed = false;
    if let Some(spelling) = settings.spelling() {
        changed |= name != spelling.as_slice();
        name.copy_from_slice(&spelling);
    }
    if settings.mix_domain_case() {
        changed |= mix_case(domain);
    }
    changed | adjust_host(prefix, fields, settings)
}
fn mix_case(domain: &mut [u8]) -> bool {
    let mut changed = false;
    for (index, byte) in domain.iter_mut().enumerate() {
        let case = if index % 2 == 0 {
            byte.to_ascii_uppercase()
        } else {
            byte.to_ascii_lowercase()
        };
        changed |= *byte != case;
        *byte = case;
    }
    changed
}
fn adjust_host(prefix: &mut Vec<u8>, fields: &mut HttpHeadFields, settings: HttpHostCase) -> bool {
    let mut changed = false;
    if settings.trim_host_ows() {
        let len = prefix.len();
        fields.trim_ows(prefix);
        changed |= prefix.len() != len;
    }
    if settings.move_host_space_to_user_agent() {
        changed |= fields.move_host_space_to_user_agent(prefix);
    }
    if settings.host_trailing_dot() {
        changed |= fields.add_host_trailing_dot(prefix);
    }
    if settings.host_trailing_tab() {
        changed |= fields.add_host_trailing_tab(prefix);
    }
    if let Some(padding) = settings.host_padding() {
        changed |= fields.pad_host(prefix, padding);
    }
    changed
}
