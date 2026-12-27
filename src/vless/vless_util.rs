use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use tokio::io::AsyncReadExt;

use crate::address::{Address, NetLocation};
use crate::stream_reader::StreamReader;

// VLESS protocol command types
pub const COMMAND_TCP: u8 = 1;
pub const COMMAND_UDP: u8 = 2;
pub const COMMAND_MUX: u8 = 3; // Also known as XUDP - multiplexes UDP over single TCP connection

pub const XTLS_VISION_FLOW: &str = "xtls-rprx-vision";

pub async fn parse_addons_from_reader<S: AsyncReadExt + Unpin>(
    stream_reader: &mut StreamReader,
    stream: &mut S,
    addon_length: u8,
) -> std::io::Result<String> {
    let addon_bytes = stream_reader
        .read_slice(stream, addon_length as usize)
        .await?;

    parse_addons(addon_bytes)
}

fn parse_addons(addon_bytes: &[u8]) -> std::io::Result<String> {
    // Parse protobuf-encoded addons
    // Format: field_tag length data [field_tag length data ...]
    // Field 1 = flow (string)
    // Field 2 = seed (bytes)

    let mut addon_cursor = 0;
    let mut flow_string = String::new();

    while addon_cursor < addon_bytes.len() {
        let (tag, used) = read_varint(&addon_bytes[addon_cursor..])?;
        addon_cursor += used;
        let number = addon_number(tag)?;
        let data = addon_data(addon_bytes, &mut addon_cursor, number)?;
        match number {
            1 => {
                flow_string = decode_flow(data)?;
                log::debug!("Parsed flow: {}", flow_string);
            }
            2 => log::debug!("Parsed seed: {} bytes", data.len()),
            _ => log::debug!("Unknown field {}, skipping {} bytes", number, data.len()),
        }
    }

    Ok(flow_string)
}

fn decode_flow(data: &[u8]) -> std::io::Result<String> {
    std::str::from_utf8(data)
        .map(str::to_owned)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}
fn addon_number(field_tag: u64) -> std::io::Result<u64> {
    let field_number = field_tag >> 3;
    let wire_type = field_tag & 0x07;

    if wire_type != 2 || field_number == 0 || field_number > 0x1fff_ffff {
        return Err(std::io::Error::other(format!(
            "Unexpected wire type {} for field {}",
            wire_type, field_number
        )));
    }
    Ok(field_number)
}
fn addon_data<'a>(
    addon_bytes: &'a [u8],
    cursor: &mut usize,
    field_number: u64,
) -> std::io::Result<&'a [u8]> {
    let mut addon_cursor = *cursor;
    if addon_cursor >= addon_bytes.len() {
        return Err(std::io::Error::other(
            "Unexpected end of addon data reading length",
        ));
    }
    let (field_length, bytes_used) = read_varint(&addon_bytes[addon_cursor..])?;
    addon_cursor += bytes_used;
    let len = checked_length(field_length, field_number, addon_cursor, addon_bytes)?;
    *cursor = addon_cursor + len;
    Ok(&addon_bytes[addon_cursor..*cursor])
}
fn checked_length(
    field_length: u64,
    field_number: u64,
    addon_cursor: usize,
    addon_bytes: &[u8],
) -> std::io::Result<usize> {
    if field_length > (addon_bytes.len() - addon_cursor) as u64 {
        return Err(std::io::Error::other(format!(
            "Field {} length {} exceeds remaining addon bytes (cursor: {}, total: {})",
            field_number,
            field_length,
            addon_cursor,
            addon_bytes.len()
        )));
    }
    Ok(field_length as usize)
}

/// Parse VLESS remote location from stream
pub async fn parse_remote_location_from_reader<S: AsyncReadExt + Unpin>(
    stream_reader: &mut StreamReader,
    stream: &mut S,
) -> std::io::Result<NetLocation> {
    let port = stream_reader.read_u16_be(stream).await?;
    match stream_reader.read_u8(stream).await? {
        1 => {
            let mut buf = [0; 4];
            stream_reader.read_slice_into(stream, &mut buf).await?;
            Ok(NetLocation::new(Address::Ipv4(Ipv4Addr::from(buf)), port))
        }
        2 => read_domain(stream_reader, stream, port).await,
        3 => {
            let mut buf = [0; 16];
            stream_reader.read_slice_into(stream, &mut buf).await?;
            Ok(NetLocation::new(Address::Ipv6(Ipv6Addr::from(buf)), port))
        }
        invalid_type => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Invalid address type: {invalid_type}"),
        )),
    }
}
async fn read_domain<S: AsyncReadExt + Unpin>(
    stream_reader: &mut StreamReader,
    stream: &mut S,
    port: u16,
) -> std::io::Result<NetLocation> {
    let domain_name_len = stream_reader.read_u8(stream).await?;
    let domain_name_bytes = stream_reader
        .read_slice(stream, domain_name_len as usize)
        .await?;

    let address_str = std::str::from_utf8(domain_name_bytes).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Failed to decode address: {e}"),
        )
    })?;

    Ok(NetLocation::new(
        crate::address::parse_address(address_str)?,
        port,
    ))
}

pub fn vision_flow_addon_data() -> &'static [u8] {
    static INSTANCE: LazyLock<Vec<u8>> = LazyLock::new(|| {
        encode_flow_addon(XTLS_VISION_FLOW)
            .expect("Failed to encode vision flow addon at initialization")
    });
    &INSTANCE
}

fn read_varint(data: &[u8]) -> std::io::Result<(u64, usize)> {
    let mut value = 0;
    for (index, &byte) in data.iter().take(10).enumerate() {
        if index == 9 && byte > 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Varint overflow",
            ));
        }
        value |= u64::from(byte & 0x7f) << (index * 7);
        if byte & 0x80 == 0 {
            return Ok((value, index + 1));
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::UnexpectedEof,
        "Truncated varint",
    ))
}

/// Encode a flow string as protobuf addon data
/// Format: field_tag(0x0a) + length + data
/// Field 1 = flow (string), wire type 2 (length-delimited)
fn encode_flow_addon(flow: &str) -> std::io::Result<Vec<u8>> {
    let flow_bytes = flow.as_bytes();
    let flow_len = flow_bytes.len();

    if flow_len > 127 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Flow string too long for simple varint encoding",
        ));
    }

    // Field 1, wire type 2, followed by the single-byte length.
    let mut result = vec![0x0a, flow_len as u8];
    result.extend_from_slice(flow_bytes);

    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protobuf_varints_are_bounded_little_endian() {
        assert_eq!(read_varint(&[0xac, 2]).unwrap(), (300, 2));
        let mut maximum = vec![0xff; 9];
        maximum.push(1);
        assert_eq!(read_varint(&maximum).unwrap(), (u64::MAX, 10));
        maximum[9] = 2;
        assert!(read_varint(&maximum).is_err());
        for invalid in [&[][..], &[0x80], &[0x80; 10]] {
            assert!(read_varint(invalid).is_err());
        }
    }

    #[test]
    fn addon_lengths_cannot_wrap_or_escape_the_header() {
        let mut addon = vec![0x0a];
        addon.extend([0xff; 9]);
        addon.push(1);
        assert!(parse_addons(&addon).is_err());
        assert!(parse_addons(&[0x0a, 2, b'a']).is_err());
        assert!(parse_addons(&[2, 0]).is_err());
        assert_eq!(
            parse_addons(vision_flow_addon_data()).unwrap(),
            XTLS_VISION_FLOW
        );
        let mut long = vec![0x0a, 0x80, 1];
        long.extend([b'x'; 128]);
        assert_eq!(parse_addons(&long).unwrap(), "x".repeat(128));
    }
}
