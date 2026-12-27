use std::net::IpAddr;
use std::num::NonZeroU16;
use std::ops::Range;

use blazecore_domain::anti_dpi::{HostnameMarker, HttpHostPadding, TcpInspectionLimit};
use rustls::pki_types::DnsName;

use crate::address::NetLocation;

const MAX_HEADERS: usize = 128;
const ABSOLUTE_SCHEMES: [(&str, u16); 2] = [("http://", 80), ("https://", 443)];
const MAX_SCHEME_PREFIX: usize = "https://".len();

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(super) enum Inspection {
    NeedMore,
    Finished(Option<Head>),
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(super) struct Head {
    pub(super) hostname: Option<String>,
    pub(super) fields: HttpHeadFields,
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct Host {
    hostname: String,
    fields: HttpHostFields,
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct HttpHostFields {
    name: Range<usize>,
    domain: Range<usize>,
    authority_end: usize,
    can_pad: bool,
    can_dot: bool,
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct HttpHeadFields {
    method_end: usize,
    request_target: Range<usize>,
    head_end: usize,
    host: Option<HttpHostFields>,
}

mod fields;

fn field_range(prefix: &[u8], field: &str) -> Option<Range<usize>> {
    let offset = field.as_ptr().addr().checked_sub(prefix.as_ptr().addr())?;
    let end = offset.checked_add(field.len())?;
    (end <= prefix.len()).then_some(offset..end)
}

#[derive(Default)]
pub(super) struct HttpProbe {
    scanned: usize,
    line_start: usize,
    request_line_complete: bool,
    method_end: Option<usize>,
    #[cfg(test)]
    work: ProbeWork,
}

#[cfg(test)]
#[derive(Default)]
struct ProbeWork {
    scanned_bytes: usize,
    request_line_parses: usize,
    head_parses: usize,
}

impl HttpProbe {
    pub(super) fn inspect(&mut self, prefix: &[u8]) -> Inspection {
        // Scan each byte once, then parse the completed head once. Tiny TCP fragments
        // must not repeatedly reparse an ever-growing header section.
        for index in self.scanned..prefix.len() {
            #[cfg(test)]
            {
                self.work.scanned_bytes += 1;
            }
            if !Self::valid_byte(prefix, index)
                || (!self.request_line_complete && !self.inspect_request_line_byte(prefix, index))
            {
                return Inspection::Finished(None);
            }
            if prefix[index] == b'\n'
                && let Some(result) = self.line_end(prefix, index + 1)
            {
                return result;
            }
        }
        self.scanned = prefix.len();
        Inspection::NeedMore
    }
    fn valid_byte(prefix: &[u8], index: usize) -> bool {
        let byte = prefix[index];
        let after_cr = index > 0 && prefix[index - 1] == b'\r';
        if after_cr != (byte == b'\n') {
            return false;
        }
        !byte.is_ascii_control() || matches!(byte, b'\r' | b'\n' | b'\t')
    }
    fn line_end(&mut self, prefix: &[u8], end: usize) -> Option<Inspection> {
        if !self.request_line_complete {
            if !self.parse_line(&prefix[..end]) {
                return Some(Inspection::Finished(None));
            }
            self.request_line_complete = true;
        } else if end - self.line_start == 2 {
            #[cfg(test)]
            {
                self.work.head_parses += 1;
            }
            return Some(Inspection::Finished(
                self.method_end
                    .and_then(|method_end| parse_head(&prefix[..end], method_end)),
            ));
        }
        self.line_start = end;
        None
    }
    fn parse_line(&mut self, line: &[u8]) -> bool {
        #[cfg(test)]
        {
            self.work.request_line_parses += 1;
        }
        let mut request = httparse::Request::new(&mut []);
        request.parse(line).is_ok() && request_target(&request).is_some()
    }
    fn inspect_request_line_byte(&mut self, prefix: &[u8], index: usize) -> bool {
        let byte = prefix[index];
        if !byte.is_ascii() {
            return false;
        }
        if let Some(method_end) = self.method_end {
            return index - method_end > MAX_SCHEME_PREFIX
                || supported_target_prefix(prefix, method_end, index);
        }
        if byte == b' ' {
            if ::http::Method::from_bytes(&prefix[..index]).is_err() {
                return false;
            }
            self.method_end = Some(index);
        }
        true
    }
}

fn supported_target_prefix(prefix: &[u8], method_end: usize, index: usize) -> bool {
    let target = &prefix[method_end + 1..=index];
    if matches!(target[0], b'/' | b'*') {
        return true;
    }
    if &prefix[..method_end] == b"CONNECT" {
        return false;
    }
    ABSOLUTE_SCHEMES.iter().any(|(scheme, _)| {
        let len = target.len().min(scheme.len());
        target[..len].eq_ignore_ascii_case(&scheme.as_bytes()[..len])
    })
}

enum RequestTarget<'a> {
    Local,
    Absolute {
        authority: DnsAuthority<'a>,
        default_port: u16,
    },
}

struct DnsAuthority<'a> {
    domain: &'a str,
    port: u16,
}

fn request_target<'a>(request: &httparse::Request<'_, 'a>) -> Option<RequestTarget<'a>> {
    if !matches!(request.version, Some(0 | 1)) || request.method == Some("CONNECT") {
        return None;
    }
    match request.path? {
        "*" => (request.method == Some("OPTIONS")).then_some(RequestTarget::Local),
        target if target.starts_with('/') => {
            valid_path_query(target).then_some(RequestTarget::Local)
        }
        target => absolute_target(target),
    }
}

fn absolute_target(target: &str) -> Option<RequestTarget<'_>> {
    let (scheme, default_port) = ABSOLUTE_SCHEMES.into_iter().find(|(scheme, _)| {
        target
            .get(..scheme.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
    })?;
    let remainder = &target[scheme.len()..];
    let authority_end = remainder.find(['/', '?']).unwrap_or(remainder.len());
    let (authority, path_query) = remainder.split_at(authority_end);
    if !valid_path_query(path_query) {
        return None;
    }
    Some(RequestTarget::Absolute {
        authority: dns_authority(authority, default_port)?,
        default_port,
    })
}

fn dns_authority(authority: &str, default_port: u16) -> Option<DnsAuthority<'_>> {
    let (domain, port) = match authority.split_once(':') {
        Some((domain, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => {
            (domain, port.parse::<NonZeroU16>().ok()?.get())
        }
        Some(_) => return None,
        None => (authority, default_port),
    };
    if !has_dns_spelling(domain.as_bytes()) {
        return None;
    }
    // The borrowed validator also rejects ambiguous IPv4-like numeric names.
    DnsName::try_from(domain).ok()?;
    Some(DnsAuthority { domain, port })
}

fn has_dns_spelling(domain: &[u8]) -> bool {
    domain
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
}

fn valid_path_query(target: &str) -> bool {
    // httparse checks request-line syntax, not RFC 3986 path/query characters.
    let mut bytes = target.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            if !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !byte.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/?".contains(&byte) {
            return false;
        }
    }
    true
}

fn parse_head(bytes: &[u8], method_end: usize) -> Option<Head> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    if !request.parse(bytes).ok()?.is_complete() {
        return None;
    }
    let target_range = field_range(bytes, request.path?)?;
    let AuthorityFields { hostname, host } = parse_authority(&request, bytes)?;
    Some(Head {
        hostname,
        fields: HttpHeadFields {
            method_end,
            request_target: target_range,
            head_end: bytes.len(),
            host,
        },
    })
}
#[derive(Default)]
struct AuthorityFields {
    hostname: Option<String>,
    host: Option<HttpHostFields>,
}
fn parse_authority(request: &httparse::Request<'_, '_>, bytes: &[u8]) -> Option<AuthorityFields> {
    Some(match request_target(request)? {
        RequestTarget::Local => parse_host(request, bytes)
            .map(AuthorityFields::from)
            .unwrap_or_default(),
        RequestTarget::Absolute {
            authority,
            default_port,
        } => {
            let header = unique_host(request)?;
            let host = dns_authority(header.value, default_port)?;
            if !host.domain.eq_ignore_ascii_case(authority.domain) || host.port != authority.port {
                return None;
            }
            // Validate both authorities for the profile without deriving a routing hostname.
            AuthorityFields {
                hostname: None,
                host: Some(header.fields(bytes, host.domain, false)?),
            }
        }
    })
}
impl From<Host> for AuthorityFields {
    fn from(host: Host) -> Self {
        Self {
            hostname: Some(host.hostname),
            host: Some(host.fields),
        }
    }
}
struct HostHeader<'a> {
    name: &'a str,
    value: &'a str,
    can_pad: bool,
}
fn unique_host<'a>(request: &httparse::Request<'_, 'a>) -> Option<HostHeader<'a>> {
    let mut host = None;
    let mut can_pad = request.headers.len() < MAX_HEADERS
        && request
            .method
            .is_some_and(|method| !method.eq_ignore_ascii_case("CONNECT"));
    for header in request.headers.iter() {
        if header.name.eq_ignore_ascii_case("host") {
            if host.replace(header).is_some() {
                return None;
            }
        } else if can_pad && padding_conflict(header) {
            can_pad = false;
        }
    }
    parse_header(host?, can_pad)
}
fn parse_header<'a>(header: &httparse::Header<'a>, can_pad: bool) -> Option<HostHeader<'a>> {
    let authority = std::str::from_utf8(header.value)
        .ok()?
        .trim_matches([' ', '\t']);
    Some(HostHeader {
        name: header.name,
        value: authority,
        can_pad,
    })
}

fn padding_conflict(header: &httparse::Header<'_>) -> bool {
    header.name.eq_ignore_ascii_case("x-padding")
        || header.name.eq_ignore_ascii_case("upgrade")
        || header.name.eq_ignore_ascii_case("transfer-encoding")
        || header.name.eq_ignore_ascii_case("trailer")
        || (header.name.eq_ignore_ascii_case("connection")
            && header.value.split(|&byte| byte == b',').any(|token| {
                let token = token.trim_ascii();
                token.eq_ignore_ascii_case(b"x-padding") || token.eq_ignore_ascii_case(b"upgrade")
            }))
}

fn parse_host(request: &httparse::Request<'_, '_>, prefix: &[u8]) -> Option<Host> {
    let header = unique_host(request)?;
    let authority = header.value;
    if let Some((_, port)) = authority.rsplit_once(':')
        && (port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    let location = NetLocation::from_authority(authority, Some(80)).ok()?;
    let name = location.address().hostname()?;
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.ends_with('.') || name.parse::<IpAddr>().is_ok() || DnsName::try_from(name).is_err() {
        return None;
    }
    let domain = authority
        .split_once(':')
        .map_or(authority, |(domain, _)| domain);
    Some(Host {
        hostname: name.to_ascii_lowercase(),
        fields: header.fields(prefix, domain, true)?,
    })
}

impl HostHeader<'_> {
    fn fields(&self, prefix: &[u8], domain: &str, can_dot: bool) -> Option<HttpHostFields> {
        let authority_range = field_range(prefix, self.value)?;
        Some(HttpHostFields {
            name: field_range(prefix, self.name)?,
            domain: authority_range.start..authority_range.start + domain.len(),
            authority_end: authority_range.end,
            can_pad: self.can_pad,
            can_dot,
        })
    }
}

#[cfg(test)]
mod tests;
