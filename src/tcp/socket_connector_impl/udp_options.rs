use super::*;

impl UdpFragmentation {
    pub(super) fn from_config(protocol: &ResolvedClientProxyConfig) -> Self {
        if protocol.udp_allow_ipv4_fragmentation() {
            Self::AllowIpv4
        } else if protocol.udp_dont_fragment() {
            Self::Prohibit
        } else {
            Self::System
        }
    }
}

impl DirectUdpOptions {
    pub(super) fn check_peer(self, peer: SocketAddr) -> io::Result<()> {
        let ip = peer.ip().to_canonical();
        if self.ipv4_option_padding.is_some() && !ip.is_ipv4() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp_ipv4_option_padding_bytes requires an IPv4 peer",
            ));
        }
        if self.hop_limit.is_some() && (ip.is_multicast() || ip == Ipv4Addr::BROADCAST) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "udp_hop_limit requires a unicast destination",
            ));
        }
        Ok(())
    }

    fn configure_fragmentation(self, socket: &UdpSocket, ipv6: bool) -> io::Result<()> {
        match self.fragmentation {
            UdpFragmentation::System => (),
            UdpFragmentation::Prohibit => {
                set_udp_path_mtu_discovery(socket, ipv6, self.fragmentation)?
            }
            UdpFragmentation::AllowIpv4 if ipv6 => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "udp_allow_ipv4_fragmentation requires an IPv4 peer",
                ));
            }
            UdpFragmentation::AllowIpv4 => {
                set_udp_path_mtu_discovery(socket, false, self.fragmentation)?
            }
        }
        Ok(())
    }
    fn apply(self, socket: &UdpSocket, peer: SocketAddr) -> io::Result<Option<LimitedUdpHop>> {
        // A mapped destination uses IPv4 even on the dual-stack socket.
        let ipv6 = peer.ip().to_canonical().is_ipv6();
        self.configure_fragmentation(socket, ipv6)?;
        if let Some(padding) = self.ipv4_option_padding {
            udp_ipv4_options::set(socket, padding)?;
        }
        let Some(hop_limit) = self.hop_limit else {
            return Ok(None);
        };
        let limited = self
            .hop_limit_datagrams
            .map(|count| LimitedUdpHop::new(socket, ipv6, count))
            .transpose()?;
        set_unicast_hop_limit(socket.into(), ipv6, u32::from(hop_limit.get()))?;
        Ok(limited)
    }
}

impl LimitedUdpHop {
    fn new(socket: &UdpSocket, ipv6: bool, count: NonZeroU16) -> io::Result<Self> {
        let socket = socket2::SockRef::from(socket);
        let original = if ipv6 {
            socket.unicast_hops_v6()?
        } else {
            socket.ttl_v4()?
        };
        Ok(Self {
            original,
            remaining: count.get(),
        })
    }

    pub(super) fn restore_if_exhausted(
        state: &mut Option<Self>,
        socket: &UdpSocket,
        peer: SocketAddr,
    ) -> io::Result<()> {
        if let Some(limit) = state.as_ref().filter(|limit| limit.remaining == 0) {
            set_unicast_hop_limit(
                socket.into(),
                peer.ip().to_canonical().is_ipv6(),
                limit.original,
            )?;
            *state = None;
        }
        Ok(())
    }

    pub(super) fn accepted(state: &mut Option<Self>) {
        if let Some(limit) = state {
            limit.remaining -= 1;
        }
    }
}

pub(super) fn open_direct_udp_socket(
    egress: &EgressSockets,
    peer: SocketAddr,
    bind_interface: Option<String>,
    options: DirectUdpOptions,
) -> io::Result<UdpSocketState> {
    let socket = egress.udp_for(peer, bind_interface)?;
    let hop = options.apply(&socket, peer)?;
    Ok(UdpSocketState::Open { socket, hop })
}
#[cfg(target_os = "linux")]
fn set_linux_option(socket: &UdpSocket, level: i32, option: i32, value: i32) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // The socket and initialized integer are valid until setsockopt returns.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            std::ptr::from_ref(&value).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
#[cfg(target_os = "linux")]
fn set_udp_path_mtu_discovery(
    socket: &UdpSocket,
    ipv6: bool,
    mode: UdpFragmentation,
) -> io::Result<()> {
    let (level, option) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)
    } else {
        (libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)
    };
    let value = if matches!(mode, UdpFragmentation::AllowIpv4) {
        libc::IP_PMTUDISC_DONT
    } else {
        libc::IP_PMTUDISC_DO
    };
    set_linux_option(socket, level, option, value)
}
#[cfg(windows)]
fn set_windows_option(socket: &UdpSocket, level: i32, option: i32, value: u32) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        SOCKET, SOCKET_ERROR, WSAGetLastError, setsockopt,
    };
    // The socket and initialized DWORD are valid until setsockopt returns.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            level,
            option,
            std::ptr::from_ref(&value).cast(),
            std::mem::size_of_val(&value) as i32,
        )
    };
    if result == SOCKET_ERROR {
        // Read this call's Winsock error before making another socket call.
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    Ok(())
}
#[cfg(windows)]
fn set_udp_path_mtu_discovery(
    socket: &UdpSocket,
    ipv6: bool,
    mode: UdpFragmentation,
) -> io::Result<()> {
    use windows_sys::Win32::Networking::WinSock::{
        IP_MTU_DISCOVER, IP_PMTUDISC_DO, IP_PMTUDISC_DONT, IPPROTO_IP, IPPROTO_IPV6,
        IPV6_MTU_DISCOVER,
    };

    let (level, option) = if ipv6 {
        (IPPROTO_IPV6, IPV6_MTU_DISCOVER)
    } else {
        (IPPROTO_IP, IP_MTU_DISCOVER)
    };
    let value = if matches!(mode, UdpFragmentation::AllowIpv4) {
        IP_PMTUDISC_DONT
    } else {
        IP_PMTUDISC_DO
    } as u32;
    set_windows_option(socket, level, option, value)
}
#[cfg(not(any(windows, target_os = "linux")))]
fn set_udp_path_mtu_discovery(
    _socket: &UdpSocket,
    _ipv6: bool,
    mode: UdpFragmentation,
) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        if matches!(mode, UdpFragmentation::AllowIpv4) {
            "udp_allow_ipv4_fragmentation requires Windows or Linux"
        } else {
            "udp_dont_fragment requires Windows or Linux"
        },
    ))
}
