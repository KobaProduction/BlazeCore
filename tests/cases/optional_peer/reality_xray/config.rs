use super::*;
impl Case {
    pub(super) fn server_config(
        &self,
        port: u16,
        target_port: u16,
        private_key: &str,
        signing_seed: &str,
    ) -> Value {
        let mut config = if self.server_xray {
            self.xray_server(port, target_port, private_key)
        } else {
            self.blaze_server(port, target_port, private_key)
        };
        if self.sign {
            if self.server_xray {
                config["inbounds"][0]["streamSettings"]["realitySettings"]["mldsa65Seed"] =
                    json!(signing_seed);
            } else {
                config[0]["protocol"]["reality_targets"]["cover.test"]["mldsa65_seed"] =
                    json!(signing_seed);
            }
        }
        config
    }

    pub(super) fn client_config(
        &self,
        port: u16,
        server_port: u16,
        public_key: &str,
        verify_key: &str,
    ) -> Value {
        let mut config = if self.client_xray {
            self.xray_client(port, server_port, public_key)
        } else {
            self.blaze_client(port, server_port, public_key)
        };
        if let Some(fingerprint) = self.blaze_client_fingerprint.filter(|_| !self.client_xray) {
            config[0]["rules"][0]["client_chain"]["protocol"]["fingerprint"] = json!(fingerprint);
        }
        if self.verify {
            if self.client_xray {
                config["outbounds"][0]["streamSettings"]["realitySettings"]["mldsa65Verify"] =
                    json!(verify_key);
            } else {
                config[0]["rules"][0]["client_chain"]["protocol"]["mldsa65_verify"] =
                    json!(verify_key);
            }
        }
        config
    }
}

impl Case {
    fn xray_server(&self, port: u16, target_port: u16, private_key: &str) -> Value {
        let flow = if self.vision { "xtls-rprx-vision" } else { "" };
        json!({
            "log": { "loglevel": "warning" },
            "inbounds": [{
                "listen": "0.0.0.0",
                "port": port,
                "protocol": "vless",
                "settings": {
                    "clients": [{ "id": USER, "flow": flow }],
                    "decryption": "none"
                },
                "streamSettings": Self::server_stream(target_port,private_key)
            }],
            "outbounds": [{
                "protocol": "freedom",
                "settings": {
                    "finalRules": [{ "ip": ["0.0.0.0/0", "::/0"], "action": "allow" }]
                }
            }]
        })
    }
    fn blaze_server(&self, port: u16, target_port: u16, private_key: &str) -> Value {
        json!([{
            "address": format!("0.0.0.0:{port}"),
            "protocol": {
                "type": "tls",
                "reality_targets": {
                    "cover.test": {
                        "private_key": private_key,
                        "short_ids": [SHORT_ID],
                        "dest": format!("localhost:{target_port}"),
                        "vision": self.vision,
                        "protocol": { "type": "vless", "user_id": USER }
                    }
                }
            }
        }])
    }
    fn server_stream(target_port: u16, private_key: &str) -> Value {
        json!({
            "network": "raw",
            "security": "reality",
            "realitySettings": {
                "target": format!("127.0.0.1:{target_port}"),
                "serverNames": ["cover.test"],
                "privateKey": private_key,
                "shortIds": [SHORT_ID]
            }
        })
    }
}

impl Case {
    fn xray_client(&self, port: u16, server_port: u16, public_key: &str) -> Value {
        let flow = if self.vision { "xtls-rprx-vision" } else { "" };
        json!({
            "log": { "loglevel": "warning" },
            "inbounds": [{ "listen": "0.0.0.0", "port": port, "protocol": "http" }],
            "outbounds": [{
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1",
                        "port": server_port,
                        "users": [{ "id": USER, "encryption": "none", "flow": flow }]
                    }]
                },
                "streamSettings": self.client_stream(public_key)
            }]
        })
    }
    fn blaze_client(&self, port: u16, server_port: u16, public_key: &str) -> Value {
        json!([{
            "address": format!("0.0.0.0:{port}"),
            "protocol": { "type": "http" },
            "rules": [{
                "masks": "0.0.0.0/0",
                "action": "allow",
                "client_chain": {
                    "address": format!("127.0.0.1:{server_port}"),
                    "protocol": {
                        "type": "reality",
                        "public_key": public_key,
                        "short_id": SHORT_ID,
                        "sni_hostname": "cover.test",
                        "vision": self.vision,
                        "protocol": { "type": "vless", "user_id": USER }
                    }
                }
            }]
        }])
    }
    fn client_stream(&self, public_key: &str) -> Value {
        json!({
            "network": "raw",
            "security": "reality",
            "realitySettings": {
                "serverName": "cover.test",
                "fingerprint": self.fingerprint,
                "publicKey": public_key,
                "shortId": SHORT_ID
            }
        })
    }
}
