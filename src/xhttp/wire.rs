use std::{collections::BTreeMap, io};

use http::{HeaderMap, Method, Request, StatusCode};
use subtle::ConstantTimeEq;

use crate::config::xhttp::{
    ResolvedXhttpClientConfig, ResolvedXhttpServerConfig, XhttpMetadata, XhttpMode, XhttpPadding,
    XhttpRange,
};

mod metadata;
pub(super) mod padding;
pub(super) mod uplink;

const PATH_ESCAPE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'/')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b',')
    .remove(b':')
    .remove(b';')
    .remove(b'=')
    .remove(b'@');

const SESSION_ESCAPE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

#[derive(Clone, Debug)]
pub struct Path {
    pub base: String,
    query: String,
}

impl Path {
    pub fn new(value: &str, use_path_metadata: bool) -> io::Result<Self> {
        let (path, query) = value.split_once('?').unwrap_or((value, ""));
        let mut base = path.to_owned();
        if !base.starts_with('/') {
            base.insert(0, '/');
        }
        if use_path_metadata && !base.ends_with('/') {
            base.push('/');
        }
        let path = Self {
            base,
            query: query.into(),
        };
        let _: http::uri::PathAndQuery = path
            .request("", None, &path.query)
            .parse()
            .map_err(io::Error::other)?;
        Ok(path)
    }
    fn request(&self, session: &str, sequence: Option<&str>, query: &str) -> String {
        let mut path = format!(
            "{}{}",
            percent_encoding::utf8_percent_encode(&self.base, PATH_ESCAPE),
            percent_encoding::utf8_percent_encode(session, SESSION_ESCAPE),
        );
        if let Some(sequence) = sequence {
            if !path.ends_with('/') {
                path.push('/');
            }
            path.push_str(sequence);
        }
        if !query.is_empty() {
            path.push('?');
            path.push_str(query);
        }
        path
    }
}

pub fn sample(range: (u32, u32)) -> u32 {
    rand::random_range(range.0..=range.1)
}

pub(super) struct RequestTarget<'a> {
    pub path: &'a Path,
    pub authority: &'a str,
    pub headers: &'a BTreeMap<String, String>,
    pub metadata: XhttpMetadata<'a>,
    pub padding: &'a XhttpPadding,
    pub padding_bytes: &'a XhttpRange,
}

pub(super) struct Transfer<'a> {
    pub session: &'a str,
    pub sequence: Option<u64>,
    pub upload: bool,
}
pub(super) fn request(
    config: &ResolvedXhttpClientConfig,
    target: RequestTarget<'_>,
    secure: bool,
    transfer: Transfer<'_>,
    data: Option<&[u8]>,
) -> io::Result<Request<()>> {
    let method = if transfer.upload {
        config.uplink.method()?
    } else {
        Method::GET
    };
    let scheme = if secure { "https" } else { "http" };
    let seq = transfer.sequence.map(|n| n.to_string());
    let metadata = metadata::Outgoing::new(target.metadata, transfer.session, seq.as_deref());
    let payload = data.map(|bytes| (&config.uplink, bytes));
    let mut request = target.build(scheme, method, metadata, payload)?;
    if transfer.upload && seq.is_none() && !config.no_grpc_header {
        request.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/grpc"),
        );
    }
    Ok(request)
}
impl RequestTarget<'_> {
    fn build(
        self,
        scheme: &str,
        method: Method,
        metadata: metadata::Outgoing<'_>,
        payload: Option<(&crate::config::xhttp::XhttpUplink, &[u8])>,
    ) -> io::Result<Request<()>> {
        let authority = self.authority;
        let uri = format!("{scheme}://{authority}{}", metadata.target(self.path));
        let mut request = Request::builder().method(method).uri(uri);
        for (name, value) in self.headers {
            request = request.header(name, value);
        }
        let base = percent_encoding::utf8_percent_encode(&self.path.base, PATH_ESCAPE);
        let mut request = request.body(()).map_err(io::Error::other)?;
        if let Some((settings, bytes)) = payload {
            uplink::write(settings, request.headers_mut(), bytes)?;
        }
        padding::write(
            self.padding,
            self.padding_bytes,
            &mut request,
            &format!("{scheme}://{authority}{base}"),
        )?;
        metadata.apply_headers(request.headers_mut())?;
        Ok(request)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    Options,
    One,
    Download(String),
    Upload(String),
    Packet(String, u64),
}

pub fn has_matching_headers(config: &ResolvedXhttpServerConfig, headers: &HeaderMap) -> bool {
    config.matching_headers.iter().all(|(name, accepted)| {
        let mut values = headers.get_all(name.as_str()).iter();
        let Some(value) = values.next() else {
            return false;
        };
        if values.next().is_some() {
            return false;
        }
        accepted
            .iter()
            .any(|candidate| bool::from(value.as_bytes().ct_eq(candidate.as_bytes())))
    })
}

pub fn classify(
    config: &ResolvedXhttpServerConfig,
    path: &Path,
    request: &Request<()>,
) -> Result<Kind, StatusCode> {
    check_host(config, request)?;
    let decoded_path = percent_encoding::percent_decode_str(request.uri().path())
        .decode_utf8()
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let metadata = config.metadata();
    let suffix = if metadata.uses_path() {
        decoded_path.strip_prefix(&path.base)
    } else {
        (decoded_path == path.base).then_some("")
    }
    .ok_or(StatusCode::NOT_FOUND)?;
    check_headers(config, request)?;
    classify_suffix(config, request, suffix)
}
fn check_host(config: &ResolvedXhttpServerConfig, request: &Request<()>) -> Result<(), StatusCode> {
    if let Some(host) = config.host.as_ref().filter(|host| !host.is_empty()) {
        let actual = request
            .uri()
            .authority()
            .map(|a| a.as_str())
            .or_else(|| request.headers().get("host").and_then(|v| v.to_str().ok()))
            .unwrap_or("");
        let actual: http::uri::Authority = actual.parse().map_err(|_| StatusCode::NOT_FOUND)?;
        let host: http::uri::Authority = host.parse().map_err(|_| StatusCode::NOT_FOUND)?;
        if !actual.host().eq_ignore_ascii_case(host.host()) {
            return Err(StatusCode::NOT_FOUND);
        }
    }
    Ok(())
}
fn check_headers(
    config: &ResolvedXhttpServerConfig,
    request: &Request<()>,
) -> Result<(), StatusCode> {
    if request
        .headers()
        .iter()
        .map(|(k, v)| k.as_str().len() + v.len() + 4)
        .sum::<usize>()
        > config.header_limit()
    {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    Ok(())
}
fn classify_suffix(
    config: &ResolvedXhttpServerConfig,
    request: &Request<()>,
    suffix: &str,
) -> Result<Kind, StatusCode> {
    let uplink_method = config
        .uplink
        .configured_method()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let valid_padding = padding::validate(&config.padding, &config.x_padding_bytes, request);
    if request.method() == Method::OPTIONS
        && (is_cors_preflight(request)
            || uplink_method.as_ref() != Some(&Method::OPTIONS) && valid_padding.is_err())
    {
        return Ok(Kind::Options);
    }
    valid_padding?;
    read_kind(config, request, suffix, uplink_method.as_ref())
}
fn read_kind(
    config: &ResolvedXhttpServerConfig,
    request: &Request<()>,
    suffix: &str,
    uplink_method: Option<&Method>,
) -> Result<Kind, StatusCode> {
    let metadata = config.metadata();
    let mut segments = suffix.split('/');
    let session = metadata::read(metadata.session, request, &mut segments)?;
    let sequence = metadata::read(metadata.sequence, request, &mut segments)?;
    if session.len() > config.header_limit() {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    classify_metadata(
        config.mode,
        uplink_method,
        request.method(),
        &session,
        &sequence,
    )
}

fn is_cors_preflight(request: &Request<()>) -> bool {
    request
        .headers()
        .get("access-control-request-method")
        .is_some_and(|value| !value.is_empty())
}

fn classify_metadata(
    mode: XhttpMode,
    configured_uplink: Option<&Method>,
    method: &Method,
    session: &str,
    sequence: &str,
) -> Result<Kind, StatusCode> {
    if session
        .bytes()
        .any(|byte| !crate::config::xhttp::valid_session_byte(byte))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let uplink = method != Method::GET && configured_uplink.is_none_or(|allowed| method == allowed);
    if session.is_empty() {
        return classify_single(mode, uplink, sequence);
    }
    if !sequence.is_empty() {
        return classify_packet(mode, method, uplink, session, sequence);
    }
    classify_stream(mode, method, uplink, session)
}
fn classify_single(mode: XhttpMode, uplink: bool, sequence: &str) -> Result<Kind, StatusCode> {
    let auto = mode == XhttpMode::Auto;
    if !sequence.is_empty()
        || !uplink
        || !(auto || matches!(mode, XhttpMode::StreamOne | XhttpMode::StreamUp))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Kind::One)
}
fn classify_packet(
    mode: XhttpMode,
    method: &Method,
    uplink: bool,
    session: &str,
    sequence: &str,
) -> Result<Kind, StatusCode> {
    let auto = mode == XhttpMode::Auto;
    if !(auto || mode == XhttpMode::PacketUp) {
        return Err(StatusCode::BAD_REQUEST);
    }
    if !uplink && method != Method::GET {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if !sequence.bytes().all(|c| c.is_ascii_digit()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Kind::Packet(
        session.into(),
        sequence.parse().map_err(|_| StatusCode::BAD_REQUEST)?,
    ))
}
fn classify_stream(
    mode: XhttpMode,
    method: &Method,
    uplink: bool,
    session: &str,
) -> Result<Kind, StatusCode> {
    let auto = mode == XhttpMode::Auto;
    if method == Method::GET && mode != XhttpMode::StreamOne {
        return Ok(Kind::Download(session.into()));
    }
    if uplink && (auto || mode == XhttpMode::StreamUp) {
        return Ok(Kind::Upload(session.into()));
    }
    Err(StatusCode::BAD_REQUEST)
}

#[cfg(test)]
mod tests;
