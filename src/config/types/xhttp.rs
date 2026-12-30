use std::{
    collections::{BTreeMap, HashSet},
    io,
};

pub use crate::config::resolved::{ResolvedXhttpClientConfig, ResolvedXhttpServerConfig};
use serde::{Deserialize, Serialize};

use super::{
    ClientProxyConfig, ClientQuicConfig, GlobalLimits, ServerProxyConfig, TcpConfig, Transport,
};
use crate::{address::NetLocation, option_util::OneOrSome};

mod client;
mod cookies;
mod server;
mod transport;

pub use client::{XhttpClientConfig, XhttpClientRecord, XhttpDownloadSettings};
pub use server::{XhttpServerConfig, XhttpServerRecord};
pub(crate) use transport::{contains_resolved_server, contains_server, validate_server_transport};

mod options;
mod quic_params;
use options::XhttpH2Params;
use options::XhttpSessionId;
pub(crate) use options::valid_session_byte;
pub use options::{
    PaddingMethod, PaddingPlacement, UplinkPlacement, XhttpPadding, XhttpUplink, XhttpXmux,
};
pub use quic_params::XhttpQuicParams;

pub(crate) const MAX_PADDING_BYTES: u32 = 65536;

pub(super) fn validate_session_id_size(bytes: usize) -> io::Result<()> {
    // A generated identifier is embedded in one HTTP field or an HTTP/1 request line.
    if bytes > 1024 * 1024 {
        return Err(invalid(
            "generated XHTTP session ID exceeds the HTTP field buffer limit",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum XhttpMode {
    #[default]
    #[serde(alias = "")]
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum XhttpVersion {
    #[default]
    Auto,
    H1,
    H2,
    H3,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum XhttpPlacement {
    #[default]
    #[serde(alias = "")]
    Path,
    Query,
    Header,
    Cookie,
}

impl XhttpPlacement {
    fn is_path(&self) -> bool {
        *self == Self::Path
    }
}

#[derive(Clone, Copy)]
pub(crate) struct XhttpMetaField<'a> {
    pub placement: XhttpPlacement,
    pub key: &'a str,
}

impl XhttpMetaField<'_> {
    fn validate(self) -> io::Result<()> {
        if self.placement.is_path() {
            return Ok(());
        }
        if self.placement == XhttpPlacement::Query {
            if self.key.chars().any(char::is_control) {
                return Err(invalid("invalid XHTTP metadata query key"));
            }
            return Ok(());
        }
        self.validate_key()
    }

    fn validate_key(self) -> io::Result<()> {
        let name = http::HeaderName::try_from(self.key)
            .map_err(|_| invalid("invalid XHTTP metadata header or cookie key"))?;
        if self.placement == XhttpPlacement::Header
            && (conflicts_with_framing(&name)
                || name == http::header::COOKIE
                || name == http::header::CONTENT_TYPE)
        {
            return Err(invalid(
                "XHTTP metadata header conflicts with transport framing",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct XhttpMetadata<'a> {
    pub session: XhttpMetaField<'a>,
    pub sequence: XhttpMetaField<'a>,
}

impl<'a> XhttpMetadata<'a> {
    fn new(
        session_placement: XhttpPlacement,
        session_key: Option<&'a str>,
        seq_placement: XhttpPlacement,
        seq_key: Option<&'a str>,
    ) -> Self {
        let field = |placement, key: Option<&'a str>, header, name| XhttpMetaField {
            placement,
            key: key
                .filter(|key| !key.is_empty())
                .unwrap_or(match placement {
                    XhttpPlacement::Header => header,
                    _ => name,
                }),
        };
        Self {
            session: field(session_placement, session_key, "X-Session", "x_session"),
            sequence: field(seq_placement, seq_key, "X-Seq", "x_seq"),
        }
    }

    pub fn uses_path(self) -> bool {
        self.session.placement.is_path() || self.sequence.placement.is_path()
    }

    fn validate(self) -> io::Result<()> {
        self.session.validate()?;
        self.sequence.validate()?;
        let same_key = match self.session.placement {
            XhttpPlacement::Path => false,
            XhttpPlacement::Header => self.session.key.eq_ignore_ascii_case(self.sequence.key),
            _ => self.session.key == self.sequence.key,
        };
        if self.session.placement == self.sequence.placement && same_key {
            return Err(invalid(
                "XHTTP session and sequence metadata keys must differ",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub enum XhttpRange {
    Number(i64),
    Range(String),
}

impl Default for XhttpRange {
    fn default() -> Self {
        Self::Number(0)
    }
}

impl XhttpRange {
    pub fn bounds(&self, default: (u32, u32), allow_disable: bool) -> io::Result<(u32, u32)> {
        let (min, max) = self.range()?;
        if min == 0 && max == 0 {
            return Ok(default);
        }
        if allow_disable && min == -1 && max == -1 {
            return Ok((0, 0));
        }
        if min < 0 || max < min || max > u32::MAX as i64 {
            return Err(invalid("invalid XHTTP range"));
        }
        Ok((min as u32, max as u32))
    }

    fn range(&self) -> io::Result<(i64, i64)> {
        Ok(match self {
            Self::Number(n) => (*n, *n),
            Self::Range(value) => {
                if let Ok(n) = value.parse::<i64>() {
                    (n, n)
                } else {
                    let (min, max) = value
                        .split_once('-')
                        .ok_or_else(|| invalid("expected integer or min-max range"))?;
                    (
                        min.parse().map_err(|_| invalid("invalid range minimum"))?,
                        max.parse().map_err(|_| invalid("invalid range maximum"))?,
                    )
                }
            }
        })
    }
}

pub(crate) fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn validate_path_and_host(
    path: &str,
    host: Option<&str>,
    metadata: XhttpMetadata<'_>,
) -> io::Result<()> {
    metadata.validate()?;
    crate::xhttp::wire::Path::new(path, metadata.uses_path())?;
    if let Some(host) = host.filter(|host| !host.is_empty()) {
        host.parse::<http::uri::Authority>()
            .map_err(io::Error::other)?;
    }
    Ok(())
}

fn conflicts_with_framing(name: &http::HeaderName) -> bool {
    matches!(
        name.as_str(),
        "host"
            | "keep-alive"
            | "proxy-connection"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "upgrade"
            | "te"
            | "trailer"
            | "referer"
    )
}

fn validate_header_names<'a>(
    field: &str,
    names: impl IntoIterator<Item = &'a String>,
) -> io::Result<()> {
    let mut seen = HashSet::new();
    for name in names {
        let name = http::HeaderName::try_from(name).map_err(io::Error::other)?;
        if name == http::header::HOST {
            return Err(invalid(&format!(
                "XHTTP {field} cannot include Host; use host instead"
            )));
        }
        if conflicts_with_framing(&name) {
            return Err(invalid(&format!(
                "XHTTP {field} cannot include transport framing headers"
            )));
        }
        if !seen.insert(name) {
            return Err(invalid(&format!(
                "XHTTP {field} cannot repeat a header name"
            )));
        }
    }
    Ok(())
}

fn validate_header_values<'a>(
    field: &str,
    values: impl IntoIterator<Item = &'a String>,
) -> io::Result<()> {
    for value in values {
        http::HeaderValue::try_from(value).map_err(io::Error::other)?;
        // HTTP/1 receivers strip edge whitespace and HTTP/2 and HTTP/3 forbid it,
        // so such a value never arrives as configured.
        if value.starts_with([' ', '\t']) || value.ends_with([' ', '\t']) {
            return Err(invalid(&format!(
                "XHTTP {field} values cannot start or end with whitespace"
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct XhttpLimits {
    pub max_sessions: Option<usize>,
    pub max_pending_sessions: Option<usize>,
    pub max_buffered_bytes: Option<usize>,
    pub max_session_buffered_bytes: Option<usize>,
    pub max_requests_per_connection: usize,
    pub max_requests_per_session: Option<usize>,
    pub max_requests: Option<usize>,
    pub h2_stream_window_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub h2_connection_window_bytes: Option<usize>,
    pub setup_timeout_secs: u64,
    pub packet_timeout_secs: u64,
    pub response_header_timeout_secs: u64,
}

impl Default for XhttpLimits {
    fn default() -> Self {
        Self {
            max_sessions: None,
            max_pending_sessions: None,
            max_buffered_bytes: None,
            max_session_buffered_bytes: None,
            max_requests_per_connection: 250,
            max_requests_per_session: None,
            max_requests: None,
            h2_stream_window_bytes: 4 * 1024 * 1024,
            h2_connection_window_bytes: None,
            setup_timeout_secs: 60,
            packet_timeout_secs: 300,
            response_header_timeout_secs: 60,
        }
    }
}

impl XhttpLimits {
    pub(crate) fn session_byte_limit(&self) -> Option<usize> {
        // Packet admission needs bounded predecessor headroom when bytes are capped globally.
        self.max_session_buffered_bytes.or_else(|| {
            self.max_buffered_bytes
                .map(|limit| limit.min(4 * 1024 * 1024))
        })
    }

    pub(crate) fn session_request_limit(&self) -> Option<usize> {
        self.max_requests_per_session
            .or(self.max_requests.map(|_| 128))
    }

    pub(crate) fn h2_windows(&self) -> (u32, u32) {
        self.h2_windows_with_default(8 * 1024 * 1024)
    }

    pub(crate) fn h2_client_windows(&self) -> (u32, u32) {
        let (stream, connection) = self.h2_windows_with_default(64 * 1024 * 1024);
        (stream.min(connection), connection)
    }

    fn h2_windows_with_default(&self, connection_default: usize) -> (u32, u32) {
        let stream_window = self
            .h2_stream_window_bytes
            .min(self.session_byte_limit().unwrap_or(usize::MAX))
            .min(self.max_buffered_bytes.unwrap_or(usize::MAX)) as u32;
        // HTTP/2 starts every connection with at least 65535 bytes of credit.
        let connection_window = self
            .h2_connection_window_bytes
            .unwrap_or(connection_default)
            .min(self.max_buffered_bytes.unwrap_or(usize::MAX))
            .max(65535) as u32;
        (stream_window, connection_window)
    }

    pub(crate) fn request_limit_with(&self, global_limits: GlobalLimits) -> usize {
        global_limits
            .max_streams_per_connection
            .map_or(self.max_requests_per_connection, |limit| {
                self.max_requests_per_connection.min(limit)
            })
    }

    pub fn validate(&self) -> io::Result<()> {
        if self.max_requests_per_session.is_some_and(|limit| limit < 2) {
            return Err(invalid("XHTTP session request limit must be at least 2"));
        }
        self.validate_optional_limits()?;
        if !self.valid_connection_limits() || !self.valid_timeouts() {
            return Err(invalid(
                "XHTTP limits must be positive and request count must fit u32",
            ));
        }
        Ok(())
    }

    fn validate_optional_limits(&self) -> io::Result<()> {
        for (name, limit) in [
            ("max_sessions", self.max_sessions),
            ("max_pending_sessions", self.max_pending_sessions),
            ("max_buffered_bytes", self.max_buffered_bytes),
            (
                "max_session_buffered_bytes",
                self.max_session_buffered_bytes,
            ),
            ("max_requests", self.max_requests),
        ] {
            if limit == Some(0) {
                return Err(invalid(&format!(
                    "XHTTP limits.{name} must be positive; omit it for unlimited"
                )));
            }
        }
        Ok(())
    }

    fn valid_connection_limits(&self) -> bool {
        (1..=u32::MAX as usize).contains(&self.max_requests_per_connection)
            && self.max_requests_per_connection <= tokio::sync::Semaphore::MAX_PERMITS
            && (1..=i32::MAX as usize).contains(&self.h2_stream_window_bytes)
            && self
                .h2_connection_window_bytes
                .is_none_or(|window| (65535..=i32::MAX as usize).contains(&window))
    }

    fn valid_timeouts(&self) -> bool {
        self.setup_timeout_secs > 0
            && self.packet_timeout_secs > 0
            && self.response_header_timeout_secs > 0
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct XhttpPool {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_connections: Option<usize>,
    pub max_h1_connections: usize,
    pub idle_timeout_secs: u64,
    pub h2_receive_admission: bool,
}

impl Default for XhttpPool {
    fn default() -> Self {
        Self {
            max_connections: None,
            max_h1_connections: 64,
            idle_timeout_secs: 300,
            h2_receive_admission: false,
        }
    }
}

#[cfg(test)]
mod tests;
