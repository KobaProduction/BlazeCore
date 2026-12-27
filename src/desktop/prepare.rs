use super::*;
use crate::{config::Config, tcp::chain_builder::ClientTransportFactory};
impl NetworkSession {
    pub(crate) async fn prepare(
        configs: &[crate::config::Config],
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
    ) -> io::Result<Self> {
        validate_platform(configs)?;
        #[cfg(all(target_os = "linux", feature = "flow-stack"))]
        if let Some(spec) = linux::Spec::from_configs(configs)? {
            return Self::prepare_capture(configs, factory, spec).await;
        }
        #[cfg(windows)]
        if !windows_native_requested(configs)
            && let Some(session) = windows::Session::prepare(configs, factory).await?
        {
            return Ok(Self {
                session: Some(WindowsSession::Managed(Box::new(session))),
                ..Self::default()
            });
        }
        Ok(Self::standalone(factory))
    }
    #[cfg(all(target_os = "linux", feature = "flow-stack"))]
    async fn prepare_capture(
        configs: &[Config],
        factory: &ClientTransportFactory<'_>,
        spec: linux::Spec,
    ) -> io::Result<Self> {
        if native_requested(configs) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Linux WireGuard cannot coexist with managed TUN capture",
            ));
        }
        Ok(Self {
            session: Some(LinuxSession::Managed(Box::new(
                linux::Session::prepare_scoped(spec, factory).await?,
            ))),
            ..Self::default()
        })
    }
    #[cfg(any(target_os = "linux", windows))]
    fn standalone(factory: &ClientTransportFactory<'_>) -> Self {
        #[cfg(target_os = "linux")]
        let observation = linux::NetworkEvents::new(factory.resources().network_revision().clone());
        #[cfg(windows)]
        let observation =
            windows::NetworkEvents::new(factory.resources().network_revision().clone(), false);
        Self {
            _standalone_events: match observation {
                Ok(events) => Some(events),
                Err(error) => {
                    log::warn!(
                        "Outbound network observation unavailable: {error}; automatic profiles will probe without reusing cached decisions"
                    );
                    None
                }
            },
            ..Self::default()
        }
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    fn standalone(_: &ClientTransportFactory<'_>) -> Self {
        Self::default()
    }
}
fn validate_platform(configs: &[Config]) -> io::Result<()> {
    #[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
    for config in configs {
        if let crate::config::Config::TunServer(tun) = config {
            tun.stack.validate_compiled_support()?;
        }
    }
    if native_requested(configs) && !cfg!(target_os = "linux") {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "global_settings.linux_wireguard requires the standalone Linux process",
        ));
    }
    if windows_native_requested(configs) && !cfg!(windows) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "global_settings.windows_wireguard requires the standalone Windows process",
        ));
    }
    Ok(())
}
fn native_requested(configs: &[Config]) -> bool {
    configs.iter().any(|config| {
            matches!(config, crate::config::Config::GlobalSettings(settings) if settings.linux_wireguard.is_some())
        })
}
fn windows_native_requested(configs: &[Config]) -> bool {
    configs.iter().any(|config| {
            matches!(config, crate::config::Config::GlobalSettings(settings) if settings.windows_wireguard.is_some())
        })
}
pub(crate) fn validate_config(configs: &[crate::config::ResolvedConfig]) -> io::Result<()> {
    #[cfg(all(target_os = "linux", feature = "flow-stack"))]
    {
        linux::Spec::from_resolved_configs(configs)?;
    }
    #[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
    for config in configs {
        if let crate::config::ResolvedConfig::TunServer(tun) = config {
            tun.stack.validate_compiled_support()?;
        }
    }
    #[cfg(windows)]
    windows::Session::validate_config(configs)?;
    #[cfg(not(any(target_os = "linux", windows)))]
    reject_managed(configs)?;
    Ok(())
}
#[cfg(not(any(target_os = "linux", windows)))]
fn reject_managed(configs: &[crate::config::ResolvedConfig]) -> io::Result<()> {
    for config in configs {
        let crate::config::ResolvedConfig::TunServer(tun) = config else {
            continue;
        };
        if tun.has_managed_options() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "managed TUN is currently supported on Linux and Windows",
            ));
        }
    }
    Ok(())
}
