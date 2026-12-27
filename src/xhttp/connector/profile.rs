use super::*;
pub(super) fn xhttp_config(
    config: &ResolvedClientProxyConfig,
) -> Option<&ResolvedXhttpClientConfig> {
    match config {
        ResolvedClientProxyConfig::SudokuMask(config) => xhttp_config(&config.protocol),
        ResolvedClientProxyConfig::Xhttp(config) => Some(config),
        ResolvedClientProxyConfig::Tls(tls) => xhttp_config(&tls.protocol),
        ResolvedClientProxyConfig::Reality { protocol, .. }
        | ResolvedClientProxyConfig::ShadowTls { protocol, .. } => xhttp_config(protocol),
        ResolvedClientProxyConfig::Websocket(ws) => xhttp_config(&ws.protocol),
        _ => None,
    }
}

pub(super) fn xhttp_config_mut(
    config: &mut ResolvedClientProxyConfig,
) -> Option<&mut ResolvedXhttpClientConfig> {
    match config {
        ResolvedClientProxyConfig::SudokuMask(config) => xhttp_config_mut(&mut config.protocol),
        ResolvedClientProxyConfig::Xhttp(config) => Some(config),
        ResolvedClientProxyConfig::Tls(tls) => xhttp_config_mut(&mut tls.protocol),
        ResolvedClientProxyConfig::Reality { protocol, .. }
        | ResolvedClientProxyConfig::ShadowTls { protocol, .. } => xhttp_config_mut(protocol),
        ResolvedClientProxyConfig::Websocket(ws) => xhttp_config_mut(&mut ws.protocol),
        _ => None,
    }
}
