use super::*;
impl Fixture {
    pub fn blazecore_endpoint(
        &self,
        client: bool,
        remote: u16,
        version: &str,
        mut xhttp: Value,
    ) -> Value {
        self.apply_limits(client, &mut xhttp);
        let host = if client { "127.0.0.1" } else { "0.0.0.0" };
        let mut endpoint = json!({"address":format!("{host}:{remote}"),"protocol":xhttp});
        if version == "reality" {
            endpoint["protocol"] = self.reality_protocol(client, xhttp);
        } else if version == "h3" {
            endpoint["transport"] = json!("quic");
            endpoint["quic_settings"] = if client {
                json!({"verify":false,"sni_hostname":"localhost"})
            } else {
                json!({"cert":self.tls.cert,"key":self.tls.key})
            };
        } else if !matches!(version, "plain" | "h2c") {
            endpoint["protocol"] = if client {
                json!({"type":"tls","verify":false,"sni_hostname":"localhost","protocol":xhttp})
            } else {
                json!({"type":"tls","default_target":{"cert":self.tls.cert,"key":self.tls.key,"protocol":xhttp}})
            };
        }
        endpoint
    }

    fn blazecore_config(
        &self,
        case: &Case<'_>,
        remote: u16,
        socks_port: u16,
        readiness: u16,
    ) -> Value {
        let xhttp = self.xhttp(case);
        let blazecore_endpoint = self.paced_endpoint(case, remote, xhttp.clone());
        let mut blazecore_config = if case.blazecore_client {
            json!([{"address":format!("0.0.0.0:{socks_port}"),"protocol":{"type":"socks","udp_enabled":true},
                "rules":[{"masks":"0.0.0.0/0","client_chain":blazecore_endpoint}]}])
        } else {
            json!([blazecore_endpoint,{"address":format!("0.0.0.0:{readiness}"),"protocol":{"type":"socks"}}])
        };
        if case.peer == Peer::BlazeCore {
            assert!(case.blazecore_client);
            blazecore_config.as_array_mut().unwrap().insert(
                0,
                self.blazecore_endpoint(false, remote, case.version, xhttp),
            );
        }
        blazecore_config
    }

    #[cfg(feature = "optional-peer-tests")]
    pub(super) fn xray_config(&self, case: &Case<'_>, remote: u16, socks_port: u16) -> Value {
        let stream = self.xray_transport(case);
        if case.blazecore_client {
            let settings = if case.protocol == "vless" {
                json!({"clients":[{"id":UUID}],"decryption":"none"})
            } else {
                json!({"clients":[{"password":"xhttp-test-password"}]})
            };
            json!({"log":{"loglevel":"warning"},"inbounds":[{"listen":"0.0.0.0","port":remote,
                "protocol":case.protocol,"settings":settings,"streamSettings":stream}],
                "outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1"]}]}}]})
        } else {
            let settings = if case.protocol == "vless" {
                json!({"vnext":[{"address":"127.0.0.1","port":remote,"users":[{"id":UUID,"encryption":"none"}]}]})
            } else {
                json!({"servers":[{"address":"127.0.0.1","port":remote,"password":"xhttp-test-password"}]})
            };
            json!({"log":{"loglevel":"warning"},"inbounds":[{"listen":"0.0.0.0","port":socks_port,
                "protocol":"socks","settings":{"auth":"noauth","udp":true}}],
                "outbounds":[{"protocol":case.protocol,"settings":settings,"streamSettings":stream}]})
        }
    }

    pub(super) fn client_patched_configs(
        &self,
        case: &Case<'_>,
        (remote, client_remote): (u16, u16),
        (socks_port, readiness): (u16, u16),
        patch: impl FnOnce(&mut Value),
    ) -> Result<(String, Value)> {
        let (local, peer_port) = if case.blazecore_client {
            (client_remote, remote)
        } else {
            (remote, client_remote)
        };
        let mut blazecore_config = self.blazecore_config(case, local, socks_port, readiness);
        let mut peer_config = self.peer_config(case, peer_port, socks_port);
        if case.blazecore_client {
            let index = usize::from(case.peer == Peer::BlazeCore);
            patch(&mut blazecore_config[index]["rules"][0]["client_chain"]);
        } else {
            patch(&mut peer_config);
        }
        Self::apply_stream_limit(case, &mut blazecore_config);
        Ok((serde_json::to_string(&blazecore_config)?, peer_config))
    }

    fn apply_stream_limit(case: &Case<'_>, config: &mut Value) {
        if case.version == "h3" && case.mode == "stream-one" {
            config.as_array_mut().unwrap().insert(
                0,
                json!({"global_settings":{"max_streams_per_connection":1}}),
            );
        }
    }
}

impl Fixture {
    fn reality_protocol(&self, client: bool, xhttp: Value) -> Value {
        if client {
            json!({"type":"reality","public_key":self.target.public_key,"short_id":"0123456789abcdef",
                    "sni_hostname":"localhost","protocol":xhttp})
        } else {
            json!({"type":"tls","reality_targets":{"localhost":{
                "private_key":self.target.private_key,"short_ids":["0123456789abcdef"],
                "dest":format!("localhost:{}",self.target.destination),"protocol":xhttp
            }}})
        }
    }
    fn apply_limits(&self, client: bool, xhttp: &mut Value) {
        if self.pressure {
            xhttp["limits"] = json!({
                "max_buffered_bytes":1024 * 1024,
                "max_session_buffered_bytes":256 * 1024,
            });
        }
        if !client && let Some(limit) = self.server_request_limit {
            xhttp["limits"]["max_requests_per_session"] = json!(limit);
        }
        if !client && let Some(timeout) = self.server_packet_timeout_secs {
            xhttp["limits"]["packet_timeout_secs"] = json!(timeout);
        }
        if !client && let Some(headers) = &self.matching_headers {
            xhttp["matching_headers"] = headers.clone();
        }
        if let Some(window) = self.h2_window_bytes {
            xhttp["limits"]["h2_stream_window_bytes"] = json!(window);
            xhttp["limits"]["h2_connection_window_bytes"] = json!(window);
        }
    }
}

impl Fixture {
    fn xhttp(&self, case: &Case<'_>) -> Value {
        let xhttp_version = match case.version {
            "plain" => "h1",
            "h2c" => "h2",
            "reality" => "auto",
            v => v,
        };
        let inner = if case.protocol == "vless" {
            json!({"type":"vless","user_id":UUID,"udp_enabled":true})
        } else {
            json!({"type":"trojan","password":"xhttp-test-password"})
        };
        let mut xhttp = json!({"type":"xhttp","path":XHTTP_PATH,"host":"front.test:8443",
            "http_version":xhttp_version,"mode":case.mode,"sc_max_each_post_bytes":self.post_bytes,
            "protocol":inner});
        xhttp.as_object_mut().unwrap().extend(self.metadata.clone());
        if let Some(params) = &self.quic_params {
            xhttp["quic_params"] = params.clone();
        }
        xhttp
    }
    fn paced_endpoint(&self, case: &Case<'_>, remote: u16, xhttp: Value) -> Value {
        let mut blazecore_endpoint =
            self.blazecore_endpoint(case.blazecore_client, remote, case.version, xhttp);
        // Pacing is a client-only setting.
        if case.blazecore_client {
            blazecore_xhttp(&mut blazecore_endpoint)["sc_min_posts_interval_ms"] =
                json!(self.post_interval_ms);
        }
        blazecore_endpoint
    }
}

#[cfg(feature = "optional-peer-tests")]
impl Fixture {
    fn xray_stream(&self, case: &Case<'_>) -> Value {
        let alpn = case.alpn();
        json!({
            "network":"xhttp",
            "xhttpSettings":{
                "path":XHTTP_PATH,
                "host":if case.blazecore_client {"front.test"} else {"front.test:8443"},
                "mode":case.mode,
                "extra":{"scMaxEachPostBytes":self.post_bytes,"scMinPostsIntervalMs":self.post_interval_ms}
            },
            "security":"tls",
            "tlsSettings":{
                "serverName":"localhost",
                "alpn":[alpn],
                "certificates":[{"certificateFile":self.tls.cert,"keyFile":self.tls.key}]
            }
        })
    }
    fn xray_transport(&self, case: &Case<'_>) -> Value {
        let mut stream = self.xray_stream(case);
        stream["xhttpSettings"]["extra"]
            .as_object_mut()
            .unwrap()
            .extend(self.metadata.clone());
        if let Some(params) = self.xray_quic_params.as_ref().or(self.quic_params.as_ref()) {
            stream["finalmask"] = json!({"quicParams": params});
        }
        if !case.blazecore_client {
            stream["tlsSettings"]["pinnedPeerCertSha256"] = json!(self.tls.pin);
        }
        self.xray_security(case, &mut stream);
        stream
    }
    fn xray_security(&self, case: &Case<'_>, stream: &mut Value) {
        let version = case.version;
        if matches!(version, "plain" | "h2c" | "reality") {
            stream.as_object_mut().unwrap().remove("tlsSettings");
            stream["security"] = json!(if version == "reality" {
                "reality"
            } else {
                "none"
            });
        }
        if version == "reality" {
            stream["realitySettings"] = if case.blazecore_client {
                json!({"target":format!("127.0.0.1:{}",self.target.destination),"serverNames":["localhost"],
                    "privateKey":self.target.private_key,"shortIds":["0123456789abcdef"]})
            } else {
                json!({"serverName":"localhost","password":self.target.public_key,
                    "shortId":"0123456789abcdef","fingerprint":"chrome"})
            };
        }
    }
}

impl Fixture {
    fn peer_config(&self, case: &Case<'_>, remote: u16, socks_port: u16) -> Value {
        #[cfg(not(feature = "optional-peer-tests"))]
        let _ = (remote, socks_port);
        match case.peer {
            Peer::BlazeCore => Value::Null,
            #[cfg(feature = "optional-peer-tests")]
            Peer::Xray => self.xray_config(case, remote, socks_port),
        }
    }
}
