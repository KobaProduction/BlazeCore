use super::*;
use std::fmt::{self, Display, Formatter};

struct TlsLabels {
    tls: bool,
    reality: bool,
    shadowtls: bool,
    vision: bool,
    passthrough: bool,
}
impl Display for TlsLabels {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();
        if self.tls {
            parts.push("TLS");
        }
        if self.reality {
            parts.push("REALITY");
        }
        if self.shadowtls {
            parts.push("ShadowTLSv3");
        }
        if self.passthrough {
            parts.push("SNI passthrough");
        }
        if self.vision {
            parts.push("Vision");
        }
        f.write_str(&parts.join("+"))
    }
}

fn tls_labels<P, R, H, S>(
    tls: &HashMap<String, TlsServerRecord<P, R>>,
    default: Option<&TlsServerRecord<P, R>>,
    shadow: &HashMap<String, S>,
    reality: &HashMap<String, RealityServerRecord<P, R, H>>,
    passthrough: bool,
) -> TlsLabels {
    let vision = tls.values().any(|cfg| cfg.vision)
        || default.is_some_and(|cfg| cfg.vision)
        || reality.values().any(|cfg| cfg.vision);
    TlsLabels {
        tls: !tls.is_empty() || default.is_some(),
        reality: !reality.is_empty(),
        shadowtls: !shadow.is_empty(),
        vision,
        passthrough,
    }
}

// Both representations have the same protocol vocabulary.
macro_rules! server_display {
    ($ty:ty, $($variant:ident => $name:literal),+ $(,)?) => {
        impl Display for $ty {
            fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
                match self {
                    Self::SudokuMask(config) => write!(f, "Sudoku mask ({})", config.protocol),
                    Self::Tls { tls_targets, default_tls_target, shadowtls_targets, reality_targets, passthrough_targets, .. } =>
                        tls_labels(tls_targets, default_tls_target.as_deref(), shadowtls_targets, reality_targets, !passthrough_targets.is_empty()).fmt(f),
                    $(Self::$variant { .. } => f.write_str($name),)+
                }
            }
        }
    };
}

macro_rules! server_names {
    ($($names:tt)*) => {
        server_display!(ServerProxyConfig, $($names)*);
        server_display!(ResolvedServerProxyConfig, $($names)*);
    };
}
server_names! {
    Wireguard => "WireGuard",
    Xhttp => "XHTTP",
    HttpRouter => "HTTP router",
    Http => "HTTP",
    Socks => "SOCKS",
    Shadowsocks => "Shadowsocks",
    Snell => "Snell",
    Vless => "Vless",
    Trojan => "Trojan",
    Vmess => "Vmess",
    Websocket => "Websocket",
    PortForward => "Portforward",
    Hysteria2 => "Hysteria2",
    TuicV5 => "TuicV5",
    Mixed => "Mixed (HTTP+SOCKS5)",
    Anytls => "AnyTLS",
    Naiveproxy => "NaiveProxy",
}
