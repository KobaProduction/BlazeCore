use super::candidates::canonicalize_mapped_tcp_candidates;
use super::*;
use tokio::net::{TcpSocket, TcpStream};

impl TcpSocketOptions {
    pub(super) fn from_config(config: &ResolvedClientConfig) -> Self {
        let no_delay = config
            .tcp_settings
            .as_ref()
            .map(|tc| tc.no_delay)
            .unwrap_or(true);
        Self {
            no_delay,
            max_segment_size: config.protocol.max_segment_size(),
            receive_window_clamp: config.protocol.receive_window_clamp(),
            hop_limit: config.protocol.tcp_hop_limit(),
            user_timeout: config.protocol.tcp_user_timeout_ms(),
            notsent_lowat: config.protocol.tcp_notsent_lowat_bytes(),
        }
    }
    fn configure(&self, socket: &TcpSocket, address: SocketAddr) -> io::Result<()> {
        set_tcp_max_segment_size(socket, self.max_segment_size)?;
        set_tcp_receive_window_clamp(socket, self.receive_window_clamp)?;
        set_tcp_user_timeout(socket, self.user_timeout)?;
        set_tcp_notsent_lowat(socket, self.notsent_lowat)?;
        if let Some(hop_limit) = self.hop_limit {
            set_unicast_hop_limit(socket.into(), address.is_ipv6(), u32::from(hop_limit.get()))?;
        }
        Ok(())
    }
    fn connected(&self, stream: &TcpStream) {
        if let Err(e) = set_tcp_keepalive(
            stream,
            std::time::Duration::from_secs(120),
            std::time::Duration::from_secs(30),
        ) {
            error!("Failed to set TCP keepalive: {e}");
        }
        if self.no_delay
            && let Err(e) = stream.set_nodelay(true)
        {
            error!("Failed to set TCP no-delay: {e}");
        }
    }
}

#[cfg(test)]
mod tests;

/// A first-hop TCP dial, bound to the selected route's resolver and egress policy.
pub struct NativeTcp<'a> {
    socket: &'a SocketConnectorImpl,
    resolver: &'a Arc<dyn Resolver>,
    target: ResolvedLocation,
    options: &'a TcpSocketOptions,
}

impl<'a> NativeTcp<'a> {
    pub(super) fn new(
        socket: &'a SocketConnectorImpl,
        resolver: &'a Arc<dyn Resolver>,
        target: ResolvedLocation,
    ) -> Option<Self> {
        let TransportConfig::Tcp(options) = &socket.transport else {
            return None;
        };
        Some(Self {
            socket,
            resolver,
            target,
            options,
        })
    }

    /// The caller must stop at transport readiness. No application request may enter this race.
    pub(crate) async fn setup<T, F>(
        self,
        prepare: impl Fn(Box<dyn AsyncStream>) -> F + Copy,
    ) -> io::Result<T>
    where
        F: std::future::Future<Output = io::Result<io::Result<T>>>,
    {
        let mut addresses = self
            .socket
            .tcp_addresses(self.resolver, &self.target, self.options)
            .await?;
        distinct_peers(&mut addresses);
        self.socket
            .connect_addresses(addresses, self.options, |stream| prepare(Box::new(stream)))
            .await?
    }
}

fn scope_id(address: &SocketAddr) -> u32 {
    match address {
        SocketAddr::V4(_) => 0,
        SocketAddr::V6(v6) => v6.scope_id(),
    }
}

fn distinct_peers(addresses: &mut Vec<SocketAddr>) {
    if addresses.len() < 2 {
        return;
    }
    let mut seen = std::collections::HashSet::new();
    let native: std::collections::HashSet<_> = addresses
        .iter()
        .copied()
        .filter(SocketAddr::is_ipv4)
        .collect();
    addresses.retain(|address| {
        let scope = scope_id(address);
        let ip = address.ip().to_canonical();
        // Keep a permitted native IPv4 socket over its possibly IPv6-only mapped alias.
        if address.is_ipv6() && scope == 0 && native.contains(&SocketAddr::new(ip, address.port()))
        {
            return false;
        }
        seen.insert((ip, address.port(), scope))
    });
}

impl SocketConnectorImpl {
    pub(super) async fn connect_native_tcp(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
        options: &TcpSocketOptions,
    ) -> io::Result<tokio::net::TcpStream> {
        self.connect_prepared(resolver, address, options, |stream| {
            std::future::ready(Ok(stream))
        })
        .await
    }

    pub(super) async fn greet_tcp(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
        options: &TcpSocketOptions,
        greeting: &dyn crate::tcp::proxy_connector::Greeting,
    ) -> io::Result<Box<dyn AsyncStream>> {
        self.connect_prepared(resolver, address, options, |stream| async move {
            let mut stream: Box<dyn AsyncStream> = Box::new(stream);
            match greeting.exchange(&mut stream).await {
                Ok(()) => Ok(Ok(stream)),
                Err(error) if retry_greeting(&error) => Err(error),
                // A protocol rejection terminates the race, including a rejected auth method.
                Err(error) => Ok(Err(error)),
            }
        })
        .await?
    }

    async fn connect_prepared<T, F>(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
        options: &TcpSocketOptions,
        prepare: impl Fn(TcpStream) -> F + Copy,
    ) -> io::Result<T>
    where
        F: std::future::Future<Output = io::Result<T>>,
    {
        let addresses = self.tcp_addresses(resolver, address, options).await?;
        self.connect_addresses(addresses, options, prepare).await
    }

    async fn tcp_addresses(
        &self,
        resolver: &Arc<dyn Resolver>,
        address: &ResolvedLocation,
        options: &TcpSocketOptions,
    ) -> io::Result<Vec<SocketAddr>> {
        let mut target_addrs = self
            .egress
            .resolve_tcp_candidates(resolver, address, self.direct_ip_family)
            .await?;
        if self.direct_ip_family == Some(DirectIpFamily::Ipv4Only) || options.hop_limit.is_some() {
            canonicalize_mapped_tcp_candidates(&mut target_addrs);
        }
        Ok(target_addrs)
    }

    async fn connect_addresses<T, F>(
        &self,
        addresses: Vec<SocketAddr>,
        options: &TcpSocketOptions,
        prepare: impl Fn(TcpStream) -> F + Copy,
    ) -> io::Result<T>
    where
        F: std::future::Future<Output = io::Result<T>>,
    {
        connect_tcp_candidates(addresses, |address| {
            let socket = self.egress.tcp_for(self.bind_interface.clone(), address)?;
            options.configure(&socket, address)?;
            Ok(async move {
                let stream = socket.connect(address).await?;
                options.connected(&stream);
                prepare(stream).await
            })
        })
        .await
    }
}

fn retry_greeting(error: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(
        error.kind(),
        UnexpectedEof | BrokenPipe | ConnectionReset | ConnectionAborted | TimedOut | WriteZero
    )
}

fn set_tcp_max_segment_size(
    socket: &tokio::net::TcpSocket,
    max_segment_size: Option<NonZeroU16>,
) -> std::io::Result<()> {
    let Some(max_segment_size) = max_segment_size else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    {
        socket2::SockRef::from(socket).set_tcp_mss(u32::from(max_segment_size.get()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, max_segment_size);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "max_segment_size requires Linux",
        ))
    }
}

fn set_tcp_receive_window_clamp(
    socket: &tokio::net::TcpSocket,
    receive_window_clamp: Option<NonZeroU16>,
) -> std::io::Result<()> {
    let Some(receive_window_clamp) = receive_window_clamp else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    {
        set_clamp(socket, receive_window_clamp)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, receive_window_clamp);
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "receive_window_clamp requires Linux",
        ))
    }
}

#[cfg(target_os = "linux")]
fn set_clamp(socket: &TcpSocket, receive_window_clamp: NonZeroU16) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    let value = libc::c_int::from(receive_window_clamp.get());
    // The socket stays borrowed and `value` remains valid throughout setsockopt.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_WINDOW_CLAMP,
            std::ptr::from_ref(&value).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == -1 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
fn set_tcp_user_timeout(
    socket: &tokio::net::TcpSocket,
    timeout: Option<TcpUserTimeout>,
) -> io::Result<()> {
    let Some(timeout) = timeout else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    {
        let duration = std::time::Duration::from_millis(u64::from(timeout.as_millis()));
        socket2::SockRef::from(socket).set_tcp_user_timeout(Some(duration))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, timeout);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tcp_user_timeout_ms requires Linux",
        ))
    }
}

pub(super) fn set_tcp_notsent_lowat(
    socket: &tokio::net::TcpSocket,
    lowat: Option<NonZeroU32>,
) -> io::Result<()> {
    let Some(lowat) = lowat else {
        return Ok(());
    };
    #[cfg(target_os = "linux")]
    {
        socket2::SockRef::from(socket).set_tcp_notsent_lowat(lowat.get())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (socket, lowat);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tcp_notsent_lowat_bytes requires Linux",
        ))
    }
}
