use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};

pub(super) fn configuration(
    key_path: &Path,
    listen_port: u16,
    peers: &[Peer],
) -> io::Result<Configuration> {
    let mut keys = Vec::with_capacity(MAX_KEY_FILE_SIZE as usize);
    let mut config = Configuration {
        bytes: [0; MAX_CONFIG_SIZE],
        used: INTERFACE_SIZE,
    };
    let result = File::open(key_path)?
        .take(MAX_KEY_FILE_SIZE)
        .read_to_end(&mut keys)
        .and_then(|_| write_configuration(&keys, listen_port, peers, &mut config));
    erase(&mut keys);
    result?;
    Ok(config)
}

pub(super) fn write_configuration(
    keys: &[u8],
    listen_port: u16,
    peers: &[Peer],
    config: &mut Configuration,
) -> io::Result<()> {
    const PRIVATE_KEY_AND_LISTEN_PORT: u32 = (1 << 1) | (1 << 2);
    config.bytes[..4].copy_from_slice(&PRIVATE_KEY_AND_LISTEN_PORT.to_ne_bytes());
    config.bytes[4..6].copy_from_slice(&listen_port.to_ne_bytes());
    config.bytes[72..76].copy_from_slice(&(peers.len() as u32).to_ne_bytes());

    let mut keys = str::from_utf8(keys).map_err(|_| malformed_keys())?.lines();
    write_key(keys.next(), &mut config.bytes[6..38])?;
    for peer in peers {
        write_peer(peer, keys.next(), config)?;
    }
    if keys.next().is_some() {
        return Err(malformed_keys());
    }
    Ok(())
}

pub(super) fn write_peer(
    peer: &Peer,
    key: Option<&str>,
    config: &mut Configuration,
) -> io::Result<()> {
    const PEER_KEY_KEEPALIVE_AND_ENDPOINT: u32 = (1 << 0) | (1 << 2) | (1 << 3);
    let record = config.used;
    let endpoint = record + 76;
    config.bytes[record..record + 4]
        .copy_from_slice(&PEER_KEY_KEEPALIVE_AND_ENDPOINT.to_ne_bytes());
    write_key(key, &mut config.bytes[record + 8..record + 40])?;
    write_endpoint(peer.endpoint, &mut config.bytes[endpoint..endpoint + 28]);
    config.bytes[record + 128..record + 132]
        .copy_from_slice(&(peer.prefixes.len() as u32).to_ne_bytes());
    config.used += PEER_SIZE;

    for prefix in &peer.prefixes {
        let record = config.used;
        let family = write_address(prefix.address, &mut config.bytes[record..record + 16]);
        config.bytes[record + 16..record + 18].copy_from_slice(&family.to_ne_bytes());
        config.bytes[record + 18] = prefix.cidr;
        config.used += PREFIX_SIZE;
    }
    Ok(())
}

pub(super) fn write_endpoint(endpoint: SocketAddr, record: &mut [u8]) {
    record[2..4].copy_from_slice(&endpoint.port().to_be_bytes());
    let family = match endpoint {
        SocketAddr::V4(endpoint) => write_address((*endpoint.ip()).into(), &mut record[4..8]),
        SocketAddr::V6(endpoint) => {
            record[4..8].copy_from_slice(&endpoint.flowinfo().to_be_bytes());
            record[24..28].copy_from_slice(&endpoint.scope_id().to_ne_bytes());
            write_address((*endpoint.ip()).into(), &mut record[8..24])
        }
    };
    record[..2].copy_from_slice(&family.to_ne_bytes());
}

pub(super) fn write_address(address: IpAddr, record: &mut [u8]) -> u16 {
    match address {
        IpAddr::V4(address) => {
            record[..4].copy_from_slice(&address.octets());
            AF_INET
        }
        IpAddr::V6(address) => {
            record.copy_from_slice(&address.octets());
            AF_INET6
        }
    }
}

pub(super) fn write_key(encoded: Option<&str>, target: &mut [u8]) -> io::Result<()> {
    let mut decoded = [0; 33];
    let result = STANDARD.decode_slice(encoded.ok_or_else(malformed_keys)?, &mut decoded);
    let valid = matches!(result, Ok(32)) && decoded[..32].iter().any(|byte| *byte != 0);
    if valid {
        target.copy_from_slice(&decoded[..32]);
    }
    erase(&mut decoded);
    valid.then_some(()).ok_or_else(malformed_keys)
}

pub(super) fn malformed_keys() -> io::Error {
    invalid("expected the local private key and one public key per peer, in argument order")
}

pub(super) fn erase(bytes: &mut [u8]) {
    for byte in bytes {
        // The buffer is uniquely borrowed; the volatile store is kept on optimized builds.
        unsafe { ptr::write_volatile(byte, 0) };
    }
}
