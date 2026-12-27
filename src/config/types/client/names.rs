use super::{ClientProxyConfig, ResolvedClientProxyConfig};

// Keep the display names exhaustive and identical before and after resolution.
macro_rules! client_names {
($($variant:ident => $name:literal),+ $(,)?)=>{
impl ClientProxyConfig {
pub fn protocol_name(&self)->&'static str {
match self { $(Self::$variant { .. } => $name,)+ }
}
}
impl ResolvedClientProxyConfig {
pub fn protocol_name(&self)->&'static str {
match self { $(Self::$variant { .. } => $name,)+ }
}
}
};
}
client_names! {
            SudokuMask => "Sudoku mask",
            Direct => "Direct",
            Wireguard => "WireGuard",
            Hysteria2 => "Hysteria2",
            Tuic => "TUIC",
            Http => "HTTP",
            Socks => "SOCKS5",
            Shadowsocks => "Shadowsocks",
            Snell => "Snell",
            Vless => "VLESS",
            Trojan => "Trojan",
            Reality => "Reality",
            Tls => "TLS",
            ShadowTls => "ShadowTLS",
            Vmess => "VMess",
            Websocket => "WebSocket",
            Xhttp => "XHTTP",
            PortForward => "PortForward",
            Anytls => "AnyTLS",
            Naiveproxy => "NaiveProxy",
}
