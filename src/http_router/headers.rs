use std::{borrow::Cow, net::Ipv6Addr};

use http::{HeaderMap, HeaderName, Method, Request, Version, header, uri::Authority};

use super::config::{Action, HttpConfig};

pub(super) fn select<'a, B>(config: &'a HttpConfig, request: &Request<B>) -> Option<&'a Action> {
    let host = authority(request)?;
    let path = decoded_path(request.uri().path())?;
    Some(config.route(host.host(), &path))
}

fn authority<B>(request: &Request<B>) -> Option<Authority> {
    let uri = request.uri();
    let mut hosts = request.headers().get_all(header::HOST).iter();
    let first = hosts.next();
    if hosts.next().is_some() || request.method() == Method::CONNECT {
        return None;
    }
    let authority = match request.version() {
        Version::HTTP_11 | Version::HTTP_10 if uri.authority().is_none() => {
            first?.to_str().ok()?.parse().ok()?
        }
        Version::HTTP_2 => h2_authority(uri, first)?,
        _ => return None,
    };
    valid_authority(&authority).then_some(authority)
}

fn h2_authority(uri: &http::Uri, host: Option<&http::HeaderValue>) -> Option<Authority> {
    let authority = uri.authority()?;
    let bytes = authority.as_str().as_bytes();
    if !matches!(uri.scheme_str(), Some("http" | "https"))
        || host.is_some_and(|v| !v.as_bytes().eq_ignore_ascii_case(bytes))
    {
        return None;
    }
    Some(authority.clone())
}

pub(super) fn valid_authority(value: &Authority) -> bool {
    let host = value.host();
    let valid_port = match value.as_str().strip_prefix(host) {
        Some("") => true,
        Some(port) if port.starts_with(':') => value.port_u16().is_some(),
        _ => false,
    };
    valid_host(host) && valid_port && !value.as_str().contains('@')
}

pub(super) fn valid_host(host: &str) -> bool {
    if let Some(ip) = host.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
        return ip.parse::<Ipv6Addr>().is_ok();
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

pub(super) fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains("//")
        && !path.contains(['?', '#', '%', '\\'])
        && !path.chars().any(char::is_control)
        && !path.split('/').any(|part| matches!(part, "." | ".."))
}

fn decoded_path(path: &str) -> Option<Cow<'_, str>> {
    // Match XHTTP's single decoding pass, but refuse encoded separators.
    if path
        .as_bytes()
        .windows(3)
        .any(|s| s.eq_ignore_ascii_case(b"%2f"))
    {
        return None;
    }
    let decoded = percent_encoding::percent_decode_str(path)
        .decode_utf8()
        .ok()?;
    valid_path(&decoded).then_some(decoded)
}

pub(super) fn request(headers: &mut HeaderMap) -> Option<()> {
    if headers.contains_key(header::UPGRADE) {
        return None;
    }
    strip_hop_headers(headers)?;
    let names: Vec<_> = headers
        .keys()
        .filter(|key| identity(key.as_str()))
        .cloned()
        .collect();
    for key in names {
        headers.remove(key);
    }
    headers.remove(header::EXPECT);
    Some(())
}

fn identity(name: &str) -> bool {
    name.starts_with("x-forwarded-")
        || matches!(
            name,
            "forwarded" | "x-real-ip" | "true-client-ip" | "cf-connecting-ip" | "x-client-ip"
        )
}

pub(super) fn strip_hop_headers(headers: &mut HeaderMap) -> Option<()> {
    let mut named = Vec::new();
    for field in headers.get_all(header::CONNECTION) {
        for token in field.to_str().ok()?.split(',') {
            let name = HeaderName::from_bytes(token.trim().as_bytes()).ok()?;
            if matches!(
                name.as_str(),
                "host" | "content-length" | "transfer-encoding"
            ) {
                return None;
            }
            named.push(name);
        }
    }
    for key in named {
        headers.remove(key);
    }
    for key in HOP_HEADERS {
        headers.remove(*key);
    }
    Some(())
}

const HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "http2-settings",
];
