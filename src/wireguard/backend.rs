#[cfg(feature = "wireguard")]
mod gotatun_io;

use std::io;

#[cfg(all(
    feature = "wireguard",
    any(feature = "flow-stack", not(target_os = "linux"))
))]
use base64::{Engine, engine::general_purpose::STANDARD};
#[cfg(feature = "wireguard")]
use gotatun::{
    device::{Device, DeviceBuilder, Peer},
    x25519::{PublicKey, StaticSecret},
};
#[cfg(feature = "amneziawg")]
use tokio::task::JoinSet;

#[cfg(feature = "amneziawg")]
use super::amnezia;
#[cfg(not(all(feature = "wireguard", feature = "amneziawg")))]
use crate::config::wireguard::backend_unavailable;
use crate::config::wireguard::{WireguardDeviceConfig, WireguardProvider};

use super::{
    PeerSettings,
    io::{Factory, IpSink, IpSource},
    peer_refresh::PeerEndpointUpdate,
};

#[cfg(feature = "wireguard")]
fn gotatun_peer(settings: PeerSettings) -> Peer {
    let mut peer = Peer::new(PublicKey::from(settings.public_key.0));
    peer.allowed_ips = settings.allowed_ips;
    peer.endpoint = settings.endpoint;
    peer.preshared_key = settings.preshared_key.map(|key| key.0);
    peer.keepalive = settings.keepalive;
    if let Some(meter) = settings.meter {
        peer.traffic = Some(meter);
    }
    peer
}

#[cfg(all(
    any(unix, windows),
    any(feature = "flow-stack", not(target_os = "linux")),
    any(feature = "wireguard", feature = "amneziawg")
))]
pub(super) struct Delta {
    pub remove: std::collections::HashSet<[u8; 32]>,
    pub add: Vec<PeerSettings>,
    pub valid: Box<dyn FnOnce() -> bool + Send>,
}

pub(super) enum Backend {
    #[cfg(feature = "wireguard")]
    Wireguard(Device<(Factory, IpSink, IpSource)>),
    #[cfg(feature = "amneziawg")]
    Amnezia(JoinSet<()>, tokio::sync::mpsc::Sender<amnezia::Update>),
}

pub(super) struct IpPair {
    pub(super) sink: IpSink,
    pub(super) source: IpSource,
}

fn report_start(provider: WireguardProvider, config: &WireguardDeviceConfig) {
    let (protocol, provider) = match provider {
        WireguardProvider::GotaTun => ("WireGuard", "GotaTun"),
        WireguardProvider::AwgTun => ("AmneziaWG 3.1", "awgtun"),
    };
    log::info!(
        "{protocol} backend {provider} started, plane=userspace, policy={:?}",
        config.backend,
    );
}

impl Backend {
    pub async fn start(
        provider: WireguardProvider,
        config: &WireguardDeviceConfig,
        peers: Vec<PeerSettings>,
        udp: Factory,
        ip: IpPair,
    ) -> io::Result<Self> {
        let backend = match (provider, &config.amnezia) {
            #[cfg(feature = "amneziawg")]
            (WireguardProvider::AwgTun, Some(profile)) => {
                let profile = profile.provider_config(config.mtu)?;
                let key = config.private_key.0;
                let device = amnezia::Device::new(profile, key, peers)?;
                Ok(Self::amnezia(config.id.clone(), device, udp, ip))
            }
            #[cfg(feature = "wireguard")]
            (WireguardProvider::GotaTun, None) => Self::gotatun(config, peers, udp, ip).await,
            (WireguardProvider::GotaTun, Some(_)) | (WireguardProvider::AwgTun, None) => Err(
                io::Error::other("prepared tunnel backend and protocol profile differ"),
            ),
            #[cfg(not(all(feature = "wireguard", feature = "amneziawg")))]
            _ => Err(backend_unavailable(provider == WireguardProvider::AwgTun)),
        }?;
        report_start(provider, config);
        Ok(backend)
    }

    #[cfg(feature = "wireguard")]
    async fn gotatun(
        config: &WireguardDeviceConfig,
        peers: Vec<PeerSettings>,
        udp: Factory,
        ip: IpPair,
    ) -> io::Result<Self> {
        let empty = peers.is_empty();
        let device = DeviceBuilder::new()
            .with_udp(udp)
            .with_private_key(StaticSecret::from(config.private_key.0))
            .with_peers(peers.into_iter().map(gotatun_peer))
            .with_ip_pair(ip.sink, ip.source)
            .build()
            .await
            .map_err(|error| {
                io::Error::other(format!("WireGuard device startup failed: {error}"))
            })?;
        // GotaTun defers transport setup for an empty builder. Bind before publication.
        if empty {
            device.clear_peers().await.map_err(io::Error::other)?;
        }
        Ok(Self::Wireguard(device))
    }
    #[cfg(feature = "amneziawg")]
    fn amnezia(name: String, device: amnezia::Device, udp: Factory, ip: IpPair) -> Self {
        let (updates, incoming_updates) = tokio::sync::mpsc::channel(1);
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            if let Err(error) = device.run(&name, udp, ip, incoming_updates).await {
                log::error!("AmneziaWG endpoint {name} failed: {error}");
            }
        });
        Self::Amnezia(tasks, updates)
    }
    pub(super) async fn update_endpoints(
        &mut self,
        updates: Vec<PeerEndpointUpdate>,
    ) -> io::Result<()> {
        if updates.is_empty() {
            return Ok(());
        }
        match self {
            #[cfg(feature = "wireguard")]
            Self::Wireguard(device) => Self::refresh_device(device, updates).await,
            #[cfg(feature = "amneziawg")]
            Self::Amnezia(_, sender) => {
                let permit = sender
                    .clone()
                    .reserve_owned()
                    .await
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                permit.send(amnezia::Update::Endpoints(updates));
                Ok(())
            }
        }
    }
    #[cfg(feature = "wireguard")]
    async fn refresh_device(
        device: &mut Device<(Factory, IpSink, IpSource)>,
        updates: Vec<PeerEndpointUpdate>,
    ) -> io::Result<()> {
        for update in updates {
            let updated = device
                .set_peer_endpoint(PublicKey::from(update.key), update.endpoint)
                .await;
            if !updated {
                return Err(io::Error::other(
                    "WireGuard peer disappeared during endpoint refresh",
                ));
            }
        }
        Ok(())
    }

    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux")),
        any(feature = "wireguard", feature = "amneziawg")
    ))]
    pub(super) async fn change_peers(&mut self, delta: Delta) -> Result<(), super::live::Error> {
        match self {
            #[cfg(feature = "wireguard")]
            Self::Wireguard(device) => Self::apply_wireguard_delta(device, delta).await,
            #[cfg(feature = "amneziawg")]
            Self::Amnezia(_, tx) => {
                use super::live::Error;
                let (reply, result) = tokio::sync::oneshot::channel();
                tx.send(amnezia::Update::Peers(delta, reply))
                    .await
                    .map_err(|_| Error::Offline)?;
                result.await.map_err(|_| Error::Offline)?
            }
        }
    }

    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux")),
        feature = "wireguard"
    ))]
    // The device write guard excludes packet processing. Remove
    // session indices as well as routes, even on a PSK change.
    async fn apply_wireguard_delta(
        device: &mut Device<(Factory, IpSink, IpSource)>,
        delta: Delta,
    ) -> Result<(), super::live::Error> {
        use super::live::Error;
        let Delta { remove, add, valid } = delta;
        device
            .write(async move |device| {
                if !valid() {
                    return Err(Error::Stale);
                }
                for key in remove {
                    device.remove_peer(&PublicKey::from(key)).await;
                }
                for peer in add {
                    device.add_peer(gotatun_peer(peer));
                }
                Ok(())
            })
            .await
            .map_err(|_| Error::Offline)?
    }

    pub async fn wait(&mut self) {
        match self {
            #[cfg(feature = "wireguard")]
            Self::Wireguard(device) => device.wait().await,
            #[cfg(feature = "amneziawg")]
            Self::Amnezia(tasks, _) => {
                let _ = tasks.join_next().await;
            }
        }
    }

    #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
    pub async fn report(&self, name: &str) {
        #[cfg(feature = "wireguard")]
        match self {
            Self::Wireguard(device) => {
                for peer in device.peers().await {
                    log::info!(
                        "WireGuard endpoint {name} peer={} handshake_age={:?} rx_bytes={} tx_bytes={}",
                        STANDARD.encode(peer.peer.public_key.as_bytes()),
                        peer.stats.last_handshake,
                        peer.stats.rx_bytes,
                        peer.stats.tx_bytes,
                    );
                }
            }
            #[cfg(feature = "amneziawg")]
            Self::Amnezia(..) => {}
        }
        #[cfg(not(feature = "wireguard"))]
        let _ = name;
    }

    pub async fn stop(self) {
        match self {
            #[cfg(feature = "wireguard")]
            Self::Wireguard(device) => device.stop().await,
            #[cfg(feature = "amneziawg")]
            Self::Amnezia(mut tasks, _) => tasks.shutdown().await,
        }
    }
}
