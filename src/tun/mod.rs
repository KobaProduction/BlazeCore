//! TUN device support for blazecore.
//!
//! This module provides VPN functionality by accepting IP packets from a TUN
//! device and routing TCP/UDP traffic through configured proxy chains.
//!
//! # Architecture
//!
//! ```text
//! ┌─────────────────┐     ┌─────────────────┐     ┌─────────────────┐
//! │   TUN Device    │ ←→  │  blazecore/smoltcp  │ ←→  │  Proxy Chain    │
//! │ (IP packets)    │     │ (our TCP stack) │     │ (VLESS, etc.)   │
//! └─────────────────┘     └─────────────────┘     └─────────────────┘
//! ```
//!
//! The smoltcp stack runs in a dedicated OS thread. Each packet adapter provides
//! its own readiness and can also be interrupted by a cross-thread wakeup.
//!
//! # Platform Support
//!
//! - **Linux**: Creates TUN device with specified name/address. Requires root
//!   privileges or `CAP_NET_ADMIN` capability.
//!
//! - **Windows**: Creates Wintun with a configured address using the bundled
//!   driver. Requires an elevated process.
//!
//! - **Android**: Accepts raw FD from `VpnService.Builder.establish()`. The
//!   VPN configuration (routes, DNS, etc.) is handled by the Android VpnService.
//!   You must pass the FD via `TunServerConfig::raw_fd()`.
//!
//! - **iOS**: Accepts IP packets through the public Network Extension packet
//!   flow and the packet-flow C ABI.
//!
//! - **macOS/iOS descriptor embedding**: Supports an existing tunnel FD,
//!   using `TunServerConfig::packet_information` to select its framing.

#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
mod descriptor;
#[cfg(any(unix, windows))]
mod device;
#[cfg(all(
    any(unix, windows),
    any(feature = "flow-stack", not(target_os = "linux"))
))]
pub(crate) mod live;
#[cfg(any(
    target_os = "android",
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
mod mobile;
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
mod offload;
#[cfg(all(test, any(unix, windows), feature = "ffi"))]
mod packet_profile_tests;
#[cfg(all(test, windows, feature = "ffi"))]
pub(crate) use packet_profile_tests::udp::quinn_initial as test_quinn_initial;
#[cfg(all(target_os = "linux", any(feature = "wireguard", feature = "amneziawg")))]
mod raw_linux;
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
mod retained;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use crate::ip_stack::tcp_conn;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use crate::ip_stack::{packet, wake};
#[cfg(all(test, windows))]
use crate::thread_util::WorkerCount;
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
use descriptor::resolve_tun_fd;
#[cfg(all(target_os = "linux", any(feature = "wireguard", feature = "amneziawg")))]
pub(crate) use raw_linux::start_raw_tun;
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
pub(crate) use retained::RetainedDevice;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
mod hybrid;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
mod runtime;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
mod tcp_stack_direct;
#[cfg(all(unix, test, any(feature = "flow-stack", not(target_os = "linux"))))]
mod tcp_tests;
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
mod tun_server;
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(all(unix, test, any(feature = "flow-stack", not(target_os = "linux"))))]
use crate::ip_stack::test_gate;
#[cfg(all(unix, test, any(feature = "flow-stack", not(target_os = "linux"))))]
mod udp_tests;

// Platform module only needed for mobile FFI targets
#[cfg(all(unix, any(target_os = "android", target_os = "ios", feature = "ffi")))]
#[cfg_attr(
    all(feature = "ffi", not(any(target_os = "android", target_os = "ios"))),
    allow(dead_code)
)]
mod platform;
#[cfg(all(unix, any(target_os = "android", target_os = "ios", feature = "ffi")))]
#[cfg_attr(
    all(feature = "ffi", not(any(target_os = "android", target_os = "ios"))),
    allow(unused_imports)
)]
pub use platform::{
    FnSocketProtector, NoOpPlatformCallbacks, NoOpSocketProtector, PlatformCallbacks,
    PlatformInterface, SocketProtector,
};

#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
pub use tun_server::TunServerConfig;
#[cfg(any(
    target_os = "android",
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
pub(crate) use unix::run_tun_from_config_for_workers;
#[cfg(all(target_os = "linux", feature = "flow-stack"))]
pub(crate) use unix::start_tun_server_retained;
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
pub use unix::{
    run_tun_from_config, run_tun_from_config_with_owned_fd, run_tun_server,
    run_tun_server_with_owned_fd, start_tun_server, start_tun_server_with_owned_fd,
};
#[cfg(all(unix, any(target_os = "android", target_os = "ios", feature = "ffi")))]
pub use unix::{run_tun_from_config_protected, run_tun_from_config_protected_with_owned_fd};
#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
pub(crate) use unix::{start_tun_server_for_workers, start_tun_server_with_fd};
#[cfg(windows)]
pub(crate) use windows::{start_tun_server_for_workers, start_windows_tun};

#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use std::sync::Arc;

#[cfg(any(unix, windows))]
use tokio::sync::oneshot;
#[cfg(any(test, feature = "flow-stack", not(target_os = "linux")))]
use tokio::task::JoinError;
#[cfg(any(all(target_os = "linux", feature = "flow-stack"), test))]
use tokio::task::JoinHandle;
#[cfg(any(unix, windows))]
use tokio_util::task::AbortOnDropHandle;

#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use crate::client_proxy_selector::ClientProxySelector;
#[cfg(all(test, windows))]
use crate::clock::RuntimeClock;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use crate::config::ResolvedTunConfig;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use crate::resolver::Resolver;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use crate::tcp::{
    chain_builder::ClientTransportFactory,
    tcp_client_handler_factory::create_tcp_client_proxy_selector_for_workers,
};

#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use runtime::relay_tun;
#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
use tcp_stack_direct::{StackConfig, TcpStackDirect};

#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
impl From<&crate::config::ResolvedTunConfig> for StackConfig {
    fn from(config: &crate::config::ResolvedTunConfig) -> Self {
        Self {
            mtu: config.mtu,
            tcp_enabled: config.tcp_enabled,
            udp_enabled: config.udp_enabled,
            icmp_enabled: config.icmp_enabled,
            resource_limits: config.resource_limits.clone(),
        }
    }
}

#[cfg(any(unix, windows))]
fn report_startup(
    result: std::io::Result<()>,
    ready: Option<oneshot::Sender<std::io::Result<()>>>,
) -> std::io::Result<()> {
    if let Some(ready) = ready {
        let _ = ready.send(result);
        Ok(())
    } else {
        result
    }
}

#[cfg(any(unix, windows))]
pub(crate) struct TunTask {
    task: AbortOnDropHandle<std::io::Result<()>>,
    stop: TunStop,
}

#[cfg(any(unix, windows))]
enum TunStop {
    #[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
    Abort,
    Signal(Option<oneshot::Sender<()>>),
}

#[cfg(any(unix, windows))]
impl TunTask {
    #[cfg(any(all(target_os = "linux", feature = "flow-stack"), test))]
    pub(crate) fn cooperative(
        shutdown: oneshot::Sender<()>,
        task: JoinHandle<std::io::Result<()>>,
    ) -> Self {
        Self {
            task: AbortOnDropHandle::new(task),
            stop: TunStop::Signal(Some(shutdown)),
        }
    }

    pub(crate) fn request_stop(&mut self) {
        match &mut self.stop {
            #[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
            TunStop::Abort => self.task.abort(),
            TunStop::Signal(shutdown) => {
                if let Some(shutdown) = shutdown.take() {
                    let _ = shutdown.send(());
                }
            }
        }
    }

    pub(crate) fn task_mut(&mut self) -> &mut AbortOnDropHandle<std::io::Result<()>> {
        &mut self.task
    }

    #[cfg(any(test, feature = "flow-stack", not(target_os = "linux")))]
    pub(crate) async fn wait(self) -> Result<std::io::Result<()>, JoinError> {
        self.task.await
    }
}

#[cfg(any(unix, windows))]
enum TunShutdown {
    #[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
    RawHandle,
    Managed,
}

#[cfg(any(unix, windows))]
async fn spawn_tun_task<F>(
    mode: TunShutdown,
    run: impl FnOnce(oneshot::Receiver<()>, oneshot::Sender<std::io::Result<()>>) -> F + Send + 'static,
) -> std::io::Result<TunTask>
where
    F: Future<Output = std::io::Result<()>> + Send + 'static,
{
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let (ready_tx, ready_rx) = oneshot::channel();
    let (stop, keep_alive): (_, Option<oneshot::Sender<()>>) = match mode {
        #[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
        TunShutdown::RawHandle => (TunStop::Abort, Some(shutdown_tx)),
        TunShutdown::Managed => (TunStop::Signal(Some(shutdown_tx)), None),
    };
    let task = AbortOnDropHandle::new(tokio::spawn(async move {
        let _keep_alive = keep_alive;
        run(shutdown_rx, ready_tx).await
    }));
    ready_rx
        .await
        .map_err(|_| std::io::Error::other("TUN task exited before startup completed"))??;
    Ok(TunTask { task, stop })
}

#[cfg(windows)]
pub(crate) use device::windows::{DeviceConfig as WindowsDeviceConfig, WindowsPacketIo, sockaddr};

#[cfg(all(windows, test))]
pub(crate) use device::windows::acceptance as windows_acceptance;

#[cfg(any(
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
pub(crate) use device::packet_flow::{PacketFlowDevice, PacketFlowInput};

#[cfg(any(target_os = "android", all(test, unix, feature = "ffi")))]
pub(crate) use descriptor::duplicate_tun_fd as duplicate_mobile_tun_fd;
#[cfg(any(target_os = "android", all(test, unix, feature = "ffi")))]
pub(crate) use mobile::run_mobile_tun_fd;

#[cfg(all(test, unix, feature = "ffi"))]
pub(crate) use mobile::run_packet_flow;
#[cfg(any(
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
pub(crate) use mobile::run_packet_flow_for_workers;

#[cfg(all(test, windows))]
pub(crate) fn proxy_selector(
    config: &ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> std::io::Result<Arc<ClientProxySelector>> {
    proxy_selector_for_workers(
        config,
        resolver,
        &ClientTransportFactory::new(
            resources,
            WorkerCount::STANDALONE,
            &Arc::new(RuntimeClock::default()),
            &crate::socket_util::EgressSockets::Standalone,
        ),
    )
}

#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
#[derive(Clone)]
pub(crate) struct TunClientFactory<'a> {
    pub(crate) resolver: Arc<dyn Resolver>,
    transport: &'a ClientTransportFactory<'a>,
}

#[cfg(all(unix, any(feature = "flow-stack", not(target_os = "linux"))))]
impl<'a> TunClientFactory<'a> {
    pub(crate) fn new(
        resolver: Arc<dyn Resolver>,
        transport: &'a ClientTransportFactory<'a>,
    ) -> Self {
        Self {
            resolver,
            transport,
        }
    }

    pub(crate) fn build(
        &self,
        config: &ResolvedTunConfig,
    ) -> std::io::Result<Arc<ClientProxySelector>> {
        proxy_selector_for_workers(config, self.resolver.clone(), self.transport)
    }

    pub(crate) fn resources(&self) -> &'a Arc<crate::resources::ResourceScope> {
        self.transport.resources()
    }
}

#[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
pub(crate) fn proxy_selector_for_workers(
    config: &ResolvedTunConfig,
    resolver: Arc<dyn Resolver>,
    transport: &ClientTransportFactory<'_>,
) -> std::io::Result<Arc<ClientProxySelector>> {
    if config.stack == crate::config::tun::TunStack::RawIp {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "stack: raw_ip requires a prepared standalone Linux TUN",
        ));
    }
    let rules = config.rules.clone().into_vec();
    let mut selector =
        create_tcp_client_proxy_selector_for_workers(rules, resolver.clone(), transport)?
            .with_sniff(config.sniff);
    if let Some(enabled) = config.dns_hijack.or(config.auto_route.then_some(true)) {
        selector = selector.with_dns_interception(resolver, enabled);
    }
    selector.live_route = transport
        .routes
        .as_ref()
        .map(|table| table.route(config.name.as_deref().unwrap_or_default()));
    Ok(Arc::new(selector))
}

#[cfg(all(test, any(feature = "flow-stack", not(target_os = "linux"))))]
mod tests;
