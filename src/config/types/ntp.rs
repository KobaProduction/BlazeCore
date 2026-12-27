use std::io;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::address::NetLocation;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NtpConfig {
    pub server: NetLocation,
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn default_interval() -> u64 {
    1800
}
fn default_timeout() -> u64 {
    5
}

impl NtpConfig {
    pub(crate) fn validate(&self) -> io::Result<()> {
        if self.server.port() == 0 {
            return Err(invalid("server port must be nonzero"));
        }
        if self.server.address().hostname().is_some_and(str::is_empty) {
            return Err(invalid("server host must be nonempty"));
        }
        if !(60..=86400).contains(&self.interval_secs) {
            return Err(invalid("interval_secs must be in 60..=86400"));
        }
        if !(1..=30).contains(&self.timeout_secs) {
            return Err(invalid("timeout_secs must be in 1..=30"));
        }
        if let Some(address) = self.server.to_socket_addr_nonblocking() {
            validate_server_ip(address.ip())?;
        }
        Ok(())
    }
}

pub(crate) fn validate_server_ip(ip: IpAddr) -> io::Result<()> {
    let ip = ip.to_canonical();
    if ip.is_unspecified() || ip.is_multicast() || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
    {
        return Err(invalid("server must be a unicast address"));
    }
    Ok(())
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("global_settings.ntp: {message}"),
    )
}

#[cfg(test)]
mod tests {
    use crate::config::{create_server_configs, load_config_str};
    use serde_json::{Value, json};

    fn validate(settings: Value) -> std::io::Result<crate::config::ValidatedConfigs> {
        let document = json!({"version": 1, "settings": settings});
        create_server_configs(load_config_str(&document.to_string())?)
    }

    #[test]
    fn ntp_is_opt_in_and_round_trips() {
        for settings in [json!({}), json!({"ntp": null})] {
            assert!(validate(settings).unwrap().ntp.is_none());
        }
        for server in ["time.example:123", "127.0.0.1:123", "[::1]:123"] {
            let config = validate(json!({"ntp": {"server": server}}))
                .unwrap()
                .ntp
                .unwrap();
            assert_eq!(config.interval_secs, 1800);
            assert_eq!(config.timeout_secs, 5);
            let validated = validate(json!({"ntp": config})).unwrap();
            assert_eq!(validated.ntp.unwrap(), config);
        }
    }

    #[test]
    fn ntp_rejects_invalid_config_without_network_access() {
        for fields in invalid_settings() {
            assert!(validate(json!({"ntp":fields})).is_err(), "{fields}");
        }
        for (interval_secs, timeout_secs) in [(60, 1), (86400, 30)] {
            validate(json!({
                "ntp":{"server":"unresolvable.invalid:123","interval_secs":interval_secs,"timeout_secs":timeout_secs}
            })).unwrap();
        }
    }
    fn invalid_settings() -> [Value; 17] {
        [
            json!({}),
            json!({"server":":123"}),
            json!({"server":"time.example"}),
            json!({"server":"127.0.0.1:0"}),
            json!({"server":"0.0.0.0:123"}),
            json!({"server":"[::]:123"}),
            json!({"server":"[::ffff:0.0.0.0]:123"}),
            json!({"server":"224.0.0.1:123"}),
            json!({"server":"[ff02::1]:123"}),
            json!({"server":"[::ffff:224.0.0.1]:123"}),
            json!({"server":"255.255.255.255:123"}),
            json!({"server":"127.0.0.1:123", "enabled":true}),
            json!({"server":"127.0.0.1:123", "interval_secs":59}),
            json!({"server":"127.0.0.1:123", "interval_secs":86401}),
            json!({"server":"127.0.0.1:123", "timeout_secs":0}),
            json!({"server":"127.0.0.1:123", "timeout_secs":31}),
            json!({"server":"127.0.0.1:123", "timeout_secs":"5s"}),
        ]
    }
}
