use super::*;
impl Engine<'_> {
    pub(super) fn config(self, socks: SocketAddr, remote: SocketAddr, name: &str) -> Value {
        match self {
            Self::Xray(_) => xray_client(socks, remote, name),
            Self::BlazeCore => {
                let mut outer = json!({
                    "type": "tls", "sni_hostname": "probe.test",
                    "protocol": {"type": "vless", "user_id": USER_ID}
                });
                outer["fingerprint"] = name.into();
                json!([{"address": socks, "protocol": {"type":"socks"},
                    "rules": [{"masks":["0.0.0.0/0"], "action": "allow",
                        "client_chain": [{"address": remote, "protocol": outer}]}]}])
            }
        }
    }

    pub(super) fn server_config(self, bind: SocketAddr, keys: &CertificateFiles) -> Value {
        match self {
            Self::Xray(_) => xray_server(bind, keys),
            Self::BlazeCore => json!([{
                "address": bind, "protocol": {"type": "tls", "default_tls_target": {
                    "cert": keys.cert.to_path_buf(), "key": keys.key.to_path_buf(),
                    "allow_legacy_tls12_cbc": true,
                    "protocol": {"type": "vless", "user_id": USER_ID}
                }}
            }]),
        }
    }

    pub(super) fn command(self) -> Command {
        match self {
            Self::Xray(binary) => {
                let mut cmd = Command::new(binary);
                cmd.args(["run", "-format", "json", "-config"])
                    .env("GOMAXPROCS", "1");
                cmd
            }
            Self::BlazeCore => {
                let mut cmd = Command::new(env!("CARGO_BIN_EXE_blazecore"));
                cmd.args(["--no-reload", "--threads", "1"]);
                cmd
            }
        }
    }
}

fn xray_client(socks: SocketAddr, remote: SocketAddr, name: &str) -> Value {
    json!({
        "log": {"loglevel": "info"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": socks.port(), "protocol": "socks",
            "settings": {"auth": "noauth"}
        }],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": remote.port(),
                "users": [{"id": USER_ID, "encryption": "none"}]}]},
            "streamSettings": {"network": "raw", "security": "tls",
                "tlsSettings": {"serverName": "probe.test", "fingerprint": name}}
        }]
    })
}

fn xray_server(bind: SocketAddr, keys: &CertificateFiles) -> Value {
    json!({
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": bind.port(), "protocol": "vless",
            "settings": {"decryption": "none", "clients": [{"id": USER_ID}]},
            "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {
                "certificates": [{"certificateFile": keys.cert.to_path_buf(), "keyFile": keys.key.to_path_buf()}]
            }}
        }],
        "outbounds": [{"protocol": "freedom", "settings": {
            "finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]
        }}]
    })
}
