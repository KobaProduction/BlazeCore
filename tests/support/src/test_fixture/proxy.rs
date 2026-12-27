/// Proxy role in the test chain
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ProxyRole {
    /// Entry point - receives requests from curl/test client
    Entry,
    /// Intermediate proxy in the chain
    Intermediate,
    /// Exit proxy - sends requests to final destination
    Exit,
}

/// VMess cipher type
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum VmessCipher {
    ChaCha20Poly1305,
    Aes128Gcm,
}

impl VmessCipher {
    pub fn as_str(&self) -> &'static str {
        match self {
            VmessCipher::ChaCha20Poly1305 => "chacha20-poly1305",
            VmessCipher::Aes128Gcm => "aes-128-gcm",
        }
    }
}

/// Shadowsocks cipher type
#[derive(Debug, Clone, PartialEq)]
pub enum ShadowsocksCipher {
    Aes256Gcm,
    Aes128Gcm,
    ChaCha20IetfPoly1305,
    // 2022 ciphers require base64-encoded keys
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
    Blake3ChaCha20Poly1305,
}

impl ShadowsocksCipher {
    pub fn as_str(&self) -> &'static str {
        match self {
            ShadowsocksCipher::Aes256Gcm => "aes-256-gcm",
            ShadowsocksCipher::Aes128Gcm => "aes-128-gcm",
            ShadowsocksCipher::ChaCha20IetfPoly1305 => "chacha20-ietf-poly1305",
            ShadowsocksCipher::Blake3Aes128Gcm => "2022-blake3-aes-128-gcm",
            ShadowsocksCipher::Blake3Aes256Gcm => "2022-blake3-aes-256-gcm",
            ShadowsocksCipher::Blake3ChaCha20Poly1305 => "2022-blake3-chacha20-poly1305",
        }
    }

    /// Returns the method string for sing-box config
    pub fn singbox_method(&self) -> &'static str {
        self.as_str()
    }

    /// Returns the required key length in bytes for this cipher
    pub fn key_len(&self) -> usize {
        match self {
            ShadowsocksCipher::Aes128Gcm | ShadowsocksCipher::Blake3Aes128Gcm => 16,
            ShadowsocksCipher::Aes256Gcm
            | ShadowsocksCipher::ChaCha20IetfPoly1305
            | ShadowsocksCipher::Blake3Aes256Gcm
            | ShadowsocksCipher::Blake3ChaCha20Poly1305 => 32,
        }
    }

    /// Returns true if this is a 2022 cipher that requires base64 key
    pub fn is_2022(&self) -> bool {
        matches!(
            self,
            ShadowsocksCipher::Blake3Aes128Gcm
                | ShadowsocksCipher::Blake3Aes256Gcm
                | ShadowsocksCipher::Blake3ChaCha20Poly1305
        )
    }
}

/// Inner protocol for REALITY
#[derive(Debug, Clone)]
pub enum RealityInnerProtocol {
    Vless,
    VlessVision,
    Trojan { password: String },
}

/// REALITY configuration
#[derive(Debug, Clone)]
pub struct RealityConfig {
    pub private_key: String,
    pub public_key: String,
    pub server_name: String,
    pub short_id: String,
    pub dest: String,
    pub inner_protocol: RealityInnerProtocol,
}

/// Type of proxy server
#[derive(Debug, Clone)]
pub enum ProxyType {
    // VLESS
    BlazeCoreTlsVisionServer,
    BlazeCoreTlsVisionClient {
        upstream_ip: String,
        upstream_port: u16,
    },
    BlazeCoreVlessServer,
    BlazeCoreVlessClient {
        upstream_ip: String,
        upstream_port: u16,
    },
    BlazeCoreVlessTlsServer,
    BlazeCoreVlessTlsClient {
        upstream_ip: String,
        upstream_port: u16,
    },

    // REALITY
    BlazeCoreRealityServer {
        config: RealityConfig,
    },
    BlazeCoreRealityClient {
        upstream_ip: String,
        upstream_port: u16,
        config: RealityConfig,
    },
    BlazeCoreRealityVisionServer {
        config: RealityConfig,
    },
    BlazeCoreRealityVisionClient {
        upstream_ip: String,
        upstream_port: u16,
        config: RealityConfig,
    },

    // VMess
    BlazeCoreVmessServer {
        cipher: VmessCipher,
    },
    BlazeCoreVmessClient {
        upstream_ip: String,
        upstream_port: u16,
        cipher: VmessCipher,
    },
    BlazeCoreVmessTlsServer {
        cipher: VmessCipher,
    },
    BlazeCoreVmessTlsClient {
        upstream_ip: String,
        upstream_port: u16,
        cipher: VmessCipher,
    },

    // SOCKS
    BlazeCoreSocksServer,
    BlazeCoreSocksClient {
        upstream_ip: String,
        upstream_port: u16,
    },

    // HTTP
    BlazeCoreHttpProxy,

    // Sing-box
    SingboxVisionServer,
    SingboxVisionClient {
        upstream_ip: String,
        upstream_port: u16,
    },
    SingboxVlessServer,
    SingboxVlessClient {
        upstream_ip: String,
        upstream_port: u16,
    },
    SingboxVlessTlsServer,
    SingboxVlessTlsClient {
        upstream_ip: String,
        upstream_port: u16,
    },
    SingboxRealityVlessServer {
        config: RealityConfig,
    },
    SingboxRealityTrojanServer {
        config: RealityConfig,
    },
    SingboxRealityVlessClient {
        upstream_ip: String,
        upstream_port: u16,
        config: RealityConfig,
    },
    SingboxRealityTrojanClient {
        upstream_ip: String,
        upstream_port: u16,
        config: RealityConfig,
    },
    SingboxRealityVisionServer {
        config: RealityConfig,
    },
    SingboxRealityVisionClient {
        upstream_ip: String,
        upstream_port: u16,
        config: RealityConfig,
    },
    SingboxVmessServer {
        cipher: VmessCipher,
    },
    SingboxVmessClient {
        upstream_ip: String,
        upstream_port: u16,
        cipher: VmessCipher,
    },
    SingboxVmessTlsServer {
        cipher: VmessCipher,
    },
    SingboxVmessTlsClient {
        upstream_ip: String,
        upstream_port: u16,
        cipher: VmessCipher,
    },
    SingboxSocksServer,
    SingboxSocksClient {
        upstream_ip: String,
        upstream_port: u16,
    },
    SingboxHttpProxy {
        upstream_ip: String,
        upstream_port: u16,
    },

    // ShadowTLS (wraps inner protocol - VLESS by default)
    BlazeCoreShadowTlsLocalServer {
        password: String,
    },
    BlazeCoreShadowTlsRemoteServer {
        password: String,
        server_name: String,
        handshake_address: String,
    },
    BlazeCoreShadowTlsClient {
        upstream_ip: String,
        upstream_port: u16,
        password: String,
        sni: String,
    },
    SingboxShadowTlsServer {
        password: String,
        handshake_server: String,
        handshake_port: u16,
    },
    SingboxShadowTlsClient {
        upstream_ip: String,
        upstream_port: u16,
        password: String,
        server_name: String,
        certificate_path: String,
    },

    // Shadowsocks
    BlazeCoreShadowsocksServer {
        cipher: ShadowsocksCipher,
        password: String,
    },
    BlazeCoreShadowsocksClient {
        upstream_ip: String,
        upstream_port: u16,
        cipher: ShadowsocksCipher,
        password: String,
    },
    SingboxShadowsocksServer {
        cipher: ShadowsocksCipher,
        password: String,
    },
    SingboxShadowsocksClient {
        upstream_ip: String,
        upstream_port: u16,
        cipher: ShadowsocksCipher,
        password: String,
    },

    // Shadowsocks with UDP-over-TCP
    SingboxShadowsocksUotClient {
        upstream_ip: String,
        upstream_port: u16,
        cipher: ShadowsocksCipher,
        password: String,
        uot_version: u8, // 1 or 2
    },

    // Snell (uses Shadowsocks ciphers but different key derivation)
    BlazeCoreSnellServer {
        cipher: ShadowsocksCipher,
        password: String,
    },
    BlazeCoreSnellClient {
        upstream_ip: String,
        upstream_port: u16,
        cipher: ShadowsocksCipher,
        password: String,
    },

    // AnyTLS
    BlazeCoreAnyTlsServer {
        password: String,
        sni: String,
    },
    BlazeCoreAnyTlsClient {
        upstream_ip: String,
        upstream_port: u16,
        password: String,
        sni: String,
    },
    SingboxAnyTlsClient {
        upstream_ip: String,
        upstream_port: u16,
        password: String,
        sni: String,
    },
    SingboxAnyTlsServer {
        password: String,
        sni: String,
    },
    // NaiveProxy
    BlazeCoreNaiveProxyServer {
        username: String,
        password: String,
        sni: String,
        /// If true, use CA-signed certs installed to system trust store.
        /// Required for native naive client which doesn't support insecure mode.
        use_system_ca: bool,
        /// Optional fallback for probe resistance (file path for static serving)
        fallback: Option<String>,
    },
    BlazeCoreNaiveProxyClient {
        upstream_ip: String,
        upstream_port: u16,
        username: String,
        password: String,
        sni: String,
    },
    SingboxNaiveServer {
        username: String,
        password: String,
        sni: String,
    },
    SingboxNaiveClient {
        upstream_ip: String,
        upstream_port: u16,
        username: String,
        password: String,
        sni: String,
    },

    // Native NaiveProxy binaries (naive client, caddy forwardproxy server)
    NaiveProxyCaddyServer {
        username: String,
        password: String,
        sni: String,
    },
    NaiveProxyClient {
        upstream_ip: String,
        upstream_port: u16,
        username: String,
        password: String,
        sni: String,
    },

    // Hysteria2 (QUIC-based)
    BlazeCoreHysteria2Server {
        password: String,
    },
    SingboxHysteria2Client {
        upstream_ip: String,
        upstream_port: u16,
        password: String,
    },
    SingboxHysteria2Server {
        password: String,
    },

    // TUIC v5 (QUIC-based)
    BlazeCoreTuicServer {
        password: String,
    },
    SingboxTuicClient {
        upstream_ip: String,
        upstream_port: u16,
        password: String,
    },
    SingboxTuicServer {
        password: String,
    },

    // TUN entry (uses TUN device + netstack-smoltcp as entry point)
    // Traffic flows: curl --interface tun0 -> TUN device -> netstack -> destination (or proxy chain)
    TunEntry {
        /// TUN device name
        tun_name: String,
        /// TUN device IP address (e.g., "10.200.100.1")
        tun_ip: String,
        /// Virtual server IP within TUN subnet (e.g., "10.200.100.2")
        virtual_server_ip: String,
    },

    // H2MUX (HTTP/2 multiplexing over VLESS+TLS)
    // Server side uses BlazeCoreVlessTlsServer - h2mux is auto-detected
    SingboxH2muxVlessClient {
        upstream_ip: String,
        upstream_port: u16,
    },
    BlazeCoreH2muxVlessClient {
        upstream_ip: String,
        upstream_port: u16,
    },
}

/// A proxy server in the test chain
#[derive(Clone)]
pub struct ProxyConfig {
    pub proxy_type: ProxyType,
    pub ip: String,
    pub port: u16,
    pub role: ProxyRole,
}

/// Generate a REALITY keypair for testing
pub fn generate_reality_keypair() -> (String, String) {
    use aws_lc_rs::agreement;
    use base64::engine::{Engine as _, general_purpose::URL_SAFE_NO_PAD};
    let private_bytes = private_key_bytes();

    // Create private key from bytes
    let private_key = agreement::PrivateKey::from_private_key(&agreement::X25519, &private_bytes)
        .expect("Failed to create private key");
    let public_key_bytes = private_key
        .compute_public_key()
        .expect("Failed to compute public key");

    let private_key_b64 = URL_SAFE_NO_PAD.encode(private_bytes);
    let public_key_b64 = URL_SAFE_NO_PAD.encode(public_key_bytes.as_ref());

    (private_key_b64, public_key_b64)
}

fn private_key_bytes() -> [u8; 32] {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};
    let rng = SystemRandom::new();

    // Generate raw private key bytes
    let mut private_bytes = [0u8; 32];
    rng.fill(&mut private_bytes)
        .expect("Failed to generate random bytes");
    private_bytes
}
