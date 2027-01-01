use serde::{Deserialize, Deserializer, Serialize};
use std::{collections::HashSet, fmt, io};

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyUser {
    pub username: String,
    #[serde(deserialize_with = "super::deserialize_required_proxy_password")]
    pub password: String,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyAuthConfig {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub username: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub password: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub users: Option<Vec<ProxyUser>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub managed_users: Option<bool>,
}

impl fmt::Debug for ProxyAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyAuthConfig").finish_non_exhaustive()
    }
}

// A flattened struct alone can silently ignore misspelled authentication fields.
pub(super) fn decode<'de, D: Deserializer<'de>>(d: D) -> Result<ProxyAuthConfig, D::Error> {
    let fields = serde_json::Value::deserialize(d)?;
    serde_json::from_value(fields)
        .map_err(|_| serde::de::Error::custom("invalid proxy authentication fields"))
}

fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid or conflicting proxy credentials",
    )
}

impl ProxyAuthConfig {
    pub(crate) fn managed(&self) -> bool {
        self.managed_users == Some(true)
    }

    pub(crate) fn validate(&self, protocol: &str) -> io::Result<()> {
        let single = self.username.is_some() || self.password.is_some();
        match (&self.users, self.managed_users, single) {
            (None, None | Some(true), false) => Ok(()),
            (None, None, true) => validate_pair(
                self.username.as_deref().unwrap_or_default(),
                self.password.as_deref().unwrap_or_default(),
                protocol,
            ),
            (Some(users), None, false) if !users.is_empty() => validate_list(users, protocol),
            _ => Err(invalid()),
        }
    }
}

fn validate_list(users: &[ProxyUser], protocol: &str) -> io::Result<()> {
    let mut names = HashSet::with_capacity(users.len());
    for user in users {
        if user.username.is_empty() || !names.insert(&user.username) {
            return Err(invalid());
        }
        validate_pair(&user.username, &user.password, protocol)?;
    }
    Ok(())
}

fn validate_pair(username: &str, password: &str, protocol: &str) -> io::Result<()> {
    if password.is_empty() || (protocol != "socks5" && username.contains(':')) {
        return Err(invalid());
    }
    if protocol != "http" && (!(1..=255).contains(&username.len()) || password.len() > 255) {
        return Err(invalid());
    }
    Ok(())
}
