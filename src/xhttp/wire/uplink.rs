use std::io;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderName, HeaderValue};

use crate::config::xhttp::{UplinkPlacement, XhttpUplink};

use super::{metadata, sample};

pub(crate) fn write(
    settings: &XhttpUplink,
    headers: &mut HeaderMap,
    data: &[u8],
) -> io::Result<()> {
    let encoded = URL_SAFE_NO_PAD.encode(data);
    let bounds = settings.chunk_bounds()?;
    let key = settings.key();
    let mut remaining = encoded.as_str();
    let chunks = std::iter::from_fn(|| {
        if remaining.is_empty() {
            return None;
        }
        let length = remaining.len().min(sample(bounds) as usize);
        let (chunk, rest) = remaining.split_at(length);
        remaining = rest;
        Some(chunk)
    });
    match settings.uplink_data_placement {
        UplinkPlacement::Cookie => write_cookies(headers, key, chunks, encoded.len()),
        UplinkPlacement::Header => write_headers(headers, key, chunks),
        _ => unreachable!("body uploads pass the bytes directly"),
    }
}

fn write_headers<'a>(
    headers: &mut HeaderMap,
    key: &str,
    chunks: impl Iterator<Item = &'a str>,
) -> io::Result<()> {
    for (index, chunk) in chunks.enumerate() {
        let header = HeaderName::try_from(format!("{key}-{index}")).map_err(io::Error::other)?;
        headers.insert(
            header,
            HeaderValue::from_str(chunk).map_err(io::Error::other)?,
        );
    }
    Ok(())
}

// Configured cookies precede all payload chunks. Padding and session metadata follow.
fn write_cookies<'a>(
    headers: &mut HeaderMap,
    key: &str,
    chunks: impl Iterator<Item = &'a str>,
    encoded_len: usize,
) -> io::Result<()> {
    use http::header::COOKIE;
    use std::io::Write;

    if encoded_len == 0 {
        return Ok(());
    }
    let mut value = Vec::with_capacity(encoded_len + 128);
    for field in headers.get_all(COOKIE).iter().filter(|v| !v.is_empty()) {
        value.extend_from_slice(field.to_str().map_err(io::Error::other)?.as_bytes());
        value.extend_from_slice(b"; ");
    }
    for (index, chunk) in chunks.enumerate() {
        let separator = if index == 0 { "" } else { "; " };
        write!(value, "{separator}{key}_{index}={chunk}")?;
    }
    let mut cookie = HeaderValue::try_from(value).map_err(io::Error::other)?;
    cookie.set_sensitive(true);
    headers.insert(COOKIE, cookie);
    Ok(())
}

pub(crate) fn read(settings: &XhttpUplink, headers: &HeaderMap) -> io::Result<Vec<u8>> {
    let mut payload = Vec::new();
    let key = settings.key();
    let placement = settings.uplink_data_placement;
    if matches!(placement, UplinkPlacement::Auto | UplinkPlacement::Header) {
        let chunks = header_chunks(headers, key)?;
        URL_SAFE_NO_PAD
            .decode_vec(chunks, &mut payload)
            .map_err(io::Error::other)?;
    }
    if matches!(placement, UplinkPlacement::Auto | UplinkPlacement::Cookie) {
        let chunks = cookie_chunks(headers, key)?;
        URL_SAFE_NO_PAD
            .decode_vec(chunks, &mut payload)
            .map_err(io::Error::other)?;
    }
    Ok(payload)
}
fn cookie_chunks(headers: &HeaderMap, key: &str) -> io::Result<String> {
    // A non-text field can hide a chunk and turn a real upload into an empty packet.
    for field in headers.get_all(http::header::COOKIE) {
        field.to_str().map_err(io::Error::other)?;
    }
    let mut chunks = String::new();
    for index in 0.. {
        let Some(value) = metadata::cookie(headers, &format!("{key}_{index}")) else {
            break;
        };
        chunks.push_str(value);
    }
    Ok(chunks)
}
fn header_chunks(headers: &HeaderMap, key: &str) -> io::Result<String> {
    let mut chunks = String::new();
    for index in 0..headers.len() {
        let Some(value) = headers.get(format!("{key}-{index}")) else {
            break;
        };
        if value.is_empty() {
            break;
        }
        chunks.push_str(value.to_str().map_err(io::Error::other)?);
    }
    Ok(chunks)
}
#[test]
fn packet_up_writes_payload_cookies_before_metadata() {
    use http::header::COOKIE;
    let settings = XhttpUplink {
        uplink_data_placement: UplinkPlacement::Cookie,
        uplink_chunk_size: Some(crate::config::xhttp::XhttpRange::Number(64)),
        ..Default::default()
    };
    let mut headers = HeaderMap::new();
    headers.append(COOKIE, "route=blue".parse().unwrap());
    write(&settings, &mut headers, &[0xff; 49]).unwrap();
    let expected = format!("route=blue; x_data_0={}; x_data_1=_w", "_".repeat(64));
    assert_eq!(headers.get_all(COOKIE).iter().count(), 1);
    assert_eq!(headers[COOKIE], expected);
    assert!(headers[COOKIE].is_sensitive());
    headers.insert(
        COOKIE,
        HeaderValue::from_bytes("locale=тест".as_bytes()).unwrap(),
    );
    assert!(write(&settings, &mut headers, b"abc").is_err());
}
