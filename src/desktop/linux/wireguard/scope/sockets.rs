use super::*;
/// Observable socket identity; Linux procfs does not expose a WG socket's creating_net.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in super::super) struct SocketEvidence {
    pub(in super::super) ipv6: bool,
    pub(in super::super) local: String,
    pub(in super::super) remote: String,
    pub(in super::super) state: String,
    pub(in super::super) uid: u32,
    pub(in super::super) inode: u64,
}
pub(in super::super) type SocketPair = [SocketEvidence; 2];
pub(in super::super) fn socket_namespace(port: u16, up: bool) -> io::Result<()> {
    if up {
        socket_pair(port).map(|_| ())
    } else if socket_evidence(port)?.is_empty() {
        Ok(())
    } else {
        Err(invalid("native listen port has a foreign UDP binding"))
    }
}
pub(in super::super) fn socket_pair(port: u16) -> io::Result<SocketPair> {
    let evidence = socket_evidence(port)?;
    if let [v4, v6] = evidence.as_slice()
        && !v4.ipv6
        && v6.ipv6
        && expected_socket(v4)
        && expected_socket(v6)
    {
        return Ok([v4.clone(), v6.clone()]);
    }
    Err(invalid(
        "native WireGuard UDP sockets are not uniquely bound in this network namespace",
    ))
}
pub(in super::super) fn socket_evidence(port: u16) -> io::Result<Vec<SocketEvidence>> {
    let mut matched = Vec::new();
    for (path, ipv6) in [("/proc/net/udp", false), ("/proc/net/udp6", true)] {
        let inventory = socket_inventory(path)?;
        collect_sockets(&inventory, port, ipv6, &mut matched)?;
    }
    Ok(matched)
}
fn collect_sockets(
    inventory: &str,
    port: u16,
    ipv6: bool,
    matched: &mut Vec<SocketEvidence>,
) -> io::Result<()> {
    for (count, row) in inventory.lines().skip(1).enumerate() {
        if count >= 4096 {
            return Err(invalid("native UDP socket inventory exceeds its bound"));
        }
        if socket_port(row) != Some(port) {
            continue;
        }
        matched.push(socket_row(row, ipv6)?);
    }
    Ok(())
}
fn socket_row(row: &str, ipv6: bool) -> io::Result<SocketEvidence> {
    let fields: Vec<_> = row.split_whitespace().collect();
    if fields.len() < 10 {
        return Err(invalid("invalid native UDP socket inventory"));
    }
    Ok(SocketEvidence {
        ipv6,
        local: fields[1].into(),
        remote: fields[2].into(),
        state: fields[3].into(),
        uid: fields[7]
            .parse()
            .map_err(|_| invalid("invalid native UDP socket UID"))?,
        inode: fields[9]
            .parse()
            .map_err(|_| invalid("invalid native UDP socket inode"))?,
    })
}
pub(in super::super) fn expected_socket(socket: &SocketEvidence) -> bool {
    let zero = "0".repeat(if socket.ipv6 { 32 } else { 8 });
    socket
        .local
        .split_once(':')
        .is_some_and(|(address, _)| address == zero)
        && socket.remote == format!("{zero}:0000")
        && socket.state == "07"
        && socket.inode != 0
}

fn socket_inventory(path: &str) -> io::Result<String> {
    use std::io::Read;
    const LIMIT: u64 = 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        return Err(invalid("native UDP socket inventory exceeds its bound"));
    }
    String::from_utf8(bytes).map_err(|_| invalid("invalid native UDP socket inventory"))
}

fn socket_port(row: &str) -> Option<u16> {
    row.split_whitespace()
        .nth(1)?
        .split_once(':')
        .and_then(|(_, port)| u16::from_str_radix(port, 16).ok())
}
#[cfg(test)]
mod socket_tests {
    use super::*;
    #[test]
    fn current_namespace_socket_inventory_rejects_connected_or_bound_address() {
        let row = "0: 00000000:CA6C 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 12345 2 pointer 0";
        assert_eq!(socket_port(row), Some(51820));
        let mut sockets = Vec::new();
        collect_sockets(&format!("header\n{row}"), 51820, false, &mut sockets).unwrap();
        assert!(expected_socket(&sockets[0]));
        let mut sockets = Vec::new();
        collect_sockets(
            &format!("header\n{}", row.replace("00000000:CA6C", "0100007F:CA6C")),
            51820,
            false,
            &mut sockets,
        )
        .unwrap();
        assert!(!expected_socket(&sockets[0]));
        assert_eq!(sockets[0].uid, 0);
        assert_eq!(sockets[0].inode, 12345);
    }
}
