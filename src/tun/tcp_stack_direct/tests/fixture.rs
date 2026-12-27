use super::*;
impl TcpStackDirect {
    /// Create a new direct TCP stack.
    ///
    /// # Arguments
    /// * `fd` - Raw file descriptor for the TUN device
    /// * `mtu` - Maximum transmission unit
    ///
    /// This spawns a dedicated OS thread for running the smoltcp interface.
    /// The thread waits for TUN readiness and cross-thread notifications.
    pub fn new(tun_fd: OwnedFd, mtu: usize) -> Self {
        Self::with_config(tun_fd, TunServerConfig::new().mtu(mtu as u16)).unwrap()
    }

    pub fn with_config(tun_fd: OwnedFd, config: TunServerConfig) -> io::Result<Self> {
        Self::with_offload(tun_fd, config, false, None)
    }

    pub fn with_offload(
        tun_fd: OwnedFd,
        config: TunServerConfig,
        offload: bool,
        admission: Option<Arc<tokio::sync::Semaphore>>,
    ) -> io::Result<Self> {
        let io = UnixPacketIo::attach(
            tun_fd,
            config.mtu,
            Framing {
                packet_information: config.packet_information,
                offload,
            },
        )?;
        Self::with_device(io, StackConfig::from(&config), admission)
    }
}

impl DirectDevice<UnixPacketIo> {
    pub(super) fn new(fd: std::os::fd::RawFd, mtu: usize, packet_information: bool) -> Self {
        Self::with_unix_device(
            fd,
            mtu,
            Framing {
                packet_information,
                offload: false,
            },
        )
    }

    pub(super) fn with_unix_device(fd: std::os::fd::RawFd, mtu: usize, framing: Framing) -> Self {
        let fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) }
            .try_clone_to_owned()
            .unwrap();
        Self::with_io(UnixPacketIo::new(fd, mtu, framing), mtu)
    }
}
pub(super) fn clone_device(writer_fd: std::os::fd::RawFd) -> UnixPacketIo {
    let owned = unsafe { std::os::fd::BorrowedFd::borrow_raw(writer_fd) }
        .try_clone_to_owned()
        .unwrap();
    UnixPacketIo::new(owned, 1500, Framing::default())
}
