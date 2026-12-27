use super::*;
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsRecordSplitConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    record_split_offsets: Option<Vec<NonZeroU16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sni_split: Option<HostnameMarkersConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    client_hello_chunk_bytes: Option<NonZeroU16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    record_version: Option<TlsRecordVersionConfig>,
}

impl TlsRecordSplitConfig {
    pub(super) fn plan(&self) -> io::Result<TlsRecordPlan> {
        let plan = if let Some(chunk_bytes) = self.client_hello_chunk_bytes {
            if self.record_split_offsets.is_some() || self.sni_split.is_some() {
                return Err(crate::config::composition::invalid(
                    "tls_record_split.client_hello_chunk_bytes cannot be combined with record_split_offsets or sni_split",
                ));
            }
            TlsRecordPlan::for_client_hello_chunks(chunk_bytes).ok_or_else(|| {
                crate::config::composition::invalid(
                    "tls_record_split.client_hello_chunk_bytes must be between 1 and 16383",
                )
            })?
        } else {
            self.offset_plan()?
        };
        Ok(plan.with_record_version(self.record_version.map(Into::into)))
    }

    fn offset_plan(&self) -> io::Result<TlsRecordPlan> {
        let absolute = self
            .record_split_offsets
            .as_deref()
            .map(parse_record_offsets)
            .transpose()?;
        let markers = self.sni_markers()?;
        TlsRecordPlan::new(absolute, &markers).ok_or_else(|| {
            crate::config::composition::invalid(
                "tls_record_split accepts at most 8 boundaries including sni_split and requires unique sni_split points",
            )
        })
    }
    fn sni_markers(&self) -> io::Result<Vec<HostnameMarker>> {
        let Some(config) = &self.sni_split else {
            return Ok(Vec::new());
        };
        let points = config.as_slice();
        if points.is_empty() {
            return Err(crate::config::composition::invalid(
                "tls_record_split requires a nonempty sni_split list",
            ));
        }
        let markers = parse_hostname_markers(points, "tls_record_split.sni_split")?;
        if markers.iter().any(|marker| marker.is_http_only()) {
            return Err(crate::config::composition::invalid(
                "tls_record_split.sni_split does not accept HTTP points",
            ));
        }
        Ok(markers)
    }
}

fn parse_record_offsets(offsets: &[NonZeroU16]) -> io::Result<TlsRecordBoundaries> {
    TlsRecordBoundaries::new(offsets).ok_or_else(|| {
        crate::config::composition::invalid(
            "tls_record_split requires 1 to 8 strictly increasing record_split_offsets below 16384",
        )
    })
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsClientHelloRecordVersionConfig {
    record_version: TlsRecordVersionConfig,
}

impl TlsClientHelloRecordVersionConfig {
    pub(super) fn version(&self) -> TlsRecordVersion {
        self.record_version.into()
    }
}
#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum TlsRecordVersionConfig {
    Tls10,
    Tls12,
}

impl From<TlsRecordVersionConfig> for TlsRecordVersion {
    fn from(version: TlsRecordVersionConfig) -> Self {
        match version {
            TlsRecordVersionConfig::Tls10 => Self::Tls10,
            TlsRecordVersionConfig::Tls12 => Self::Tls12,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum HostnameMarkersConfig {
    Scalar(String),
    List(Vec<String>),
}

impl HostnameMarkersConfig {
    fn as_slice(&self) -> &[String] {
        match self {
            Self::Scalar(point) => std::slice::from_ref(point),
            Self::List(points) => points,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TcpHostnameSplitConfig {
    points: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    write_offsets: Vec<NonZeroU16>,
    #[serde(
        default,
        skip_serializing_if = "is_absent_or_zero",
        deserialize_with = "deserialize_present"
    )]
    inter_write_delay_ms: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    inter_write_delays_ms: Option<Vec<u16>>,
}

impl TcpHostnameSplitConfig {
    pub(super) fn plan(&self) -> io::Result<HostnameWritePlan> {
        let points = parse_hostname_markers(&self.points, "tcp_hostname_split")?;
        let plan = HostnameWritePlan::new(&points, &self.write_offsets).ok_or_else(|| {
            crate::config::composition::invalid(
                "tcp_hostname_split requires at least one point, unique points, strictly increasing write_offsets, and at most 8 total boundaries",
            )
        })?;
        let delay = parse_write_delays(
            "tcp_hostname_split",
            self.inter_write_delay_ms,
            self.inter_write_delays_ms.as_deref(),
        )?;
        Ok(plan.with_inter_write_delay(delay))
    }
}

fn parse_hostname_markers(points: &[String], field: &str) -> io::Result<Vec<HostnameMarker>> {
    points
        .iter()
        .map(|value| {
            parse_hostname_marker(value).ok_or_else(|| {
                crate::config::composition::invalid(format!(
                    "{field} has an invalid point: {value:?}"
                ))
            })
        })
        .collect()
}

pub(super) fn parse_hostname_marker(value: &str) -> Option<HostnameMarker> {
    let (base, suffix) = value
        .find(['+', '-'])
        .map_or((value, ""), |index| value.split_at(index));
    let point = if let Some(marker) = HostnameSplitPoint::NAMED
        .iter()
        .find(|marker| marker.name == base)
    {
        marker.point
    } else {
        parse_parameterized_split_point(base)?
    };
    let Some((&sign, digits)) = suffix.as_bytes().split_first() else {
        return Some(point.into());
    };
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let magnitude = i32::from(suffix[1..].parse::<NonZeroU16>().ok()?.get());
    let delta = if sign == b'-' { -magnitude } else { magnitude };
    Some(HostnameMarker::new(point, delta))
}

fn parse_parameterized_split_point(base: &str) -> Option<HostnameSplitPoint> {
    if let Some(id) = base.strip_prefix(TLS_EXTENSION_MARKER_PREFIX) {
        if !id.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        return Some(HostnameSplitPoint::TlsExtensionStart(id.parse().ok()?));
    }
    parse_dns_label(base)
}
fn parse_dns_label(base: &str) -> Option<HostnameSplitPoint> {
    let (boundary, index) = [
        DnsLabelBoundary::Start,
        DnsLabelBoundary::Middle,
        DnsLabelBoundary::End,
    ]
    .into_iter()
    .zip(DnsLabelBoundary::PREFIXES)
    .find_map(|(boundary, prefix)| base.strip_prefix(prefix).map(|index| (boundary, index)))?;
    if !index.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(HostnameSplitPoint::DnsLabel(
        boundary,
        DnsLabelIndex::new(index.parse().ok()?)?,
    ))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TcpWriteSplitConfig {
    first_write_bytes: NonZeroU16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    additional_write_boundaries: Vec<NonZeroU16>,
    #[serde(
        default,
        skip_serializing_if = "is_absent_or_zero",
        deserialize_with = "deserialize_present"
    )]
    inter_write_delay_ms: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    inter_write_delays_ms: Option<Vec<u16>>,
}

impl TcpWriteSplitConfig {
    pub(super) fn plan(&self) -> io::Result<AbsoluteWritePlan> {
        let boundaries =
            WriteBoundaries::new(self.first_write_bytes, &self.additional_write_boundaries)
                .ok_or_else(|| {
                    crate::config::composition::invalid(
                        "tcp_write_split requires at most 8 strictly increasing write boundaries",
                    )
                })?;
        let delay = parse_write_delays(
            "tcp_write_split",
            self.inter_write_delay_ms,
            self.inter_write_delays_ms.as_deref(),
        )?;
        Ok(AbsoluteWritePlan::with_delays(boundaries, delay))
    }
}

fn is_absent_or_zero(value: &Option<u16>) -> bool {
    value.unwrap_or_default() == 0
}

fn parse_write_delays(
    strategy: &str,
    uniform: Option<u16>,
    sequence: Option<&[u16]>,
) -> io::Result<InterWriteDelay> {
    use crate::config::composition::invalid;

    match (uniform, sequence) {
        (Some(_), Some(_)) => Err(invalid(format!(
            "{strategy} cannot combine inter_write_delay_ms and inter_write_delays_ms"
        ))),
        (None, Some(sequence)) => InterWriteDelay::from_sequence(sequence).ok_or_else(|| invalid(format!(
            "{strategy}.inter_write_delays_ms requires 1 to 8 values in 0..={MAX_INTER_WRITE_DELAY_MS}"
        ))),
        (uniform, None) => InterWriteDelay::from_millis(uniform.unwrap_or_default()).ok_or_else(|| invalid(format!(
            "{strategy}.inter_write_delay_ms must be 0..={MAX_INTER_WRITE_DELAY_MS}"
        ))),
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TcpClientHelloChunkConfig {
    chunk_bytes: NonZeroU16,
    #[serde(
        default,
        skip_serializing_if = "is_absent_or_zero",
        deserialize_with = "deserialize_present"
    )]
    inter_write_delay_ms: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    inter_write_delays_ms: Option<Vec<u16>>,
}

impl TcpClientHelloChunkConfig {
    pub(super) fn plan(&self) -> io::Result<ClientHelloChunkPlan> {
        let delay = parse_write_delays(
            "tcp_client_hello_chunk",
            self.inter_write_delay_ms,
            self.inter_write_delays_ms.as_deref(),
        )?;
        Ok(ClientHelloChunkPlan::new(self.chunk_bytes, delay))
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpHostCaseConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_spelling: Option<String>,
    #[serde(default)]
    mix_domain_case: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    trim_host_ows: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    move_host_space_to_user_agent: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    host_trailing_dot: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    host_trailing_tab: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    host_padding_bytes: Option<u16>,
}

impl HttpHostCaseConfig {
    fn host_options(&self) -> io::Result<HttpHostOptions> {
        if self.trim_host_ows && self.move_host_space_to_user_agent {
            return Err(crate::config::composition::invalid(
                "move_host_space_to_user_agent conflicts with trim_host_ows",
            ));
        }
        let host_padding = self.host_padding_bytes.map(host_padding).transpose()?;
        Ok(HttpHostOptions {
            mix_domain_case: self.mix_domain_case,
            trim_host_ows: self.trim_host_ows,
            move_host_space_to_user_agent: self.move_host_space_to_user_agent,
            host_trailing_dot: self.host_trailing_dot,
            host_trailing_tab: self.host_trailing_tab,
            host_padding,
        })
    }
    pub(super) fn settings(&self) -> io::Result<HttpHostCase> {
        HttpHostCase::with_host_options(
            self.host_spelling.as_deref(),
self.host_options()?,
        )
        .ok_or_else(|| {
            crate::config::composition::invalid(
                "http_host_case requires valid host_spelling (a case variant of Host), mix_domain_case, trim_host_ows, move_host_space_to_user_agent, host_trailing_dot, host_trailing_tab, or host_padding_bytes",
            )
        })
    }
}
fn host_padding(bytes: u16) -> io::Result<HttpHostPadding> {
    HttpHostPadding::new(bytes).ok_or_else(|| {
        crate::config::composition::invalid(format!(
            "host_padding_bytes must be between {} and {}",
            HttpHostPadding::MIN_BYTES,
            HttpHostPadding::MAX_BYTES,
        ))
    })
}
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "strategy", rename_all = "snake_case", deny_unknown_fields)]
pub enum TcpPreparationConfig {
    TlsRecordSplit(TlsRecordSplitConfig),
    TlsClientHelloCoalesce {},
    TlsClientHelloRecordVersion(TlsClientHelloRecordVersionConfig),
    HttpHostCase(HttpHostCaseConfig),
}

impl TcpPreparationConfig {
    pub(super) fn settings(&self) -> io::Result<TcpPreparation> {
        match self {
            Self::TlsRecordSplit(config) => config.plan().map(TcpPreparation::TlsRecordSplit),
            Self::TlsClientHelloCoalesce {} => Ok(TcpPreparation::TlsClientHelloCoalesce),
            Self::TlsClientHelloRecordVersion(config) => Ok(
                TcpPreparation::TlsClientHelloRecordVersion(config.record_version.into()),
            ),
            Self::HttpHostCase(config) => config.settings().map(TcpPreparation::HttpHostCase),
        }
    }
}
