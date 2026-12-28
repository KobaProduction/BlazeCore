use std::{io, net::SocketAddr, time::Duration};

use http::{HeaderValue, Uri};
use serde::{Deserialize, Serialize};
use tokio::{io::AsyncWriteExt, net::TcpStream, time::timeout};

use crate::tcp::proxy_protocol::{Version, encode};

#[derive(Debug, Default, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub inbound: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_proxy_protocol: Option<Version>,
    #[serde(skip)]
    pub address: Option<SocketAddr>,
    #[serde(skip)]
    pub lifetime: tokio_util::sync::CancellationToken,
    #[serde(skip)]
    pub(crate) internal: Option<Internal>,
    #[serde(skip)]
    pub(crate) pending: Option<std::sync::Arc<crate::tcp::loopback::Pending>>,
}

#[derive(Debug, Clone)]
pub(crate) enum Internal {
    Declared,
    Http(crate::xhttp::XhttpServer),
}

impl Target {
    pub(crate) fn mark_socket(&mut self, address: SocketAddr) {
        self.internal = None;
        self.address = Some(address);
    }

    pub(crate) fn mark_internal(&mut self) {
        self.address = None;
        self.internal = Some(Internal::Declared);
    }

    pub(crate) fn is_internal(&self) -> bool {
        self.internal.is_some()
    }

    pub(crate) fn bind_http(&mut self, server: crate::xhttp::XhttpServer) {
        self.internal = Some(Internal::Http(server));
    }

    pub(crate) fn direct_http(&self) -> Option<&crate::xhttp::XhttpServer> {
        match &self.internal {
            Some(Internal::Http(server)) => Some(server),
            _ => None,
        }
    }

    pub fn validate(&self) -> io::Result<()> {
        if self.inbound.trim().is_empty() || self.inbound.trim() != self.inbound {
            return Err(invalid("invalid target inbound name"));
        }
        if self.is_internal() {
            if self.address.is_some() || self.send_proxy_protocol.is_some() {
                return Err(invalid(
                    "internal target cannot use a socket or PROXY protocol",
                ));
            }
            return Ok(());
        }
        if self
            .address
            .is_none_or(|a| !a.ip().is_loopback() || a.port() == 0)
        {
            return Err(invalid("target must be a fixed loopback listener"));
        }
        Ok(())
    }

    pub async fn connect(
        &self,
        source: Option<SocketAddr>,
        destination: Option<SocketAddr>,
    ) -> io::Result<TcpStream> {
        self.validate()?;
        let address = self.address.ok_or_else(|| invalid("unresolved inbound"))?;
        let header = match self.send_proxy_protocol {
            None => Vec::new(),
            Some(version) => encode(
                version,
                source.ok_or_else(|| invalid("missing source address"))?,
                destination.ok_or_else(|| invalid("missing destination address"))?,
            )?,
        };
        let dial = timeout(Duration::from_secs(5), self.open(address, &header));
        tokio::select! {
            biased;
            _ = self.lifetime.cancelled() => Err(io::ErrorKind::Interrupted.into()),
            _result = dial => _result?,
        }
    }

    async fn open(&self, address: SocketAddr, header: &[u8]) -> io::Result<TcpStream> {
        self.ensure_active()?;
        let socket = loopback_socket(address)?;
        let mut socket = match &self.pending {
            Some(pending) => pending.connect(socket, address).await?,
            None => socket.connect(address).await?,
        };
        socket.set_nodelay(true)?;
        // A reloaded generation could now own a former target port.
        self.ensure_active()?;
        socket.write_all(header).await?;
        self.ensure_active()?;
        Ok(socket)
    }

    fn ensure_active(&self) -> io::Result<()> {
        if self.lifetime.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    }
}

fn loopback_socket(address: SocketAddr) -> io::Result<tokio::net::TcpSocket> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use tokio::net::TcpSocket;

    let socket = match address {
        SocketAddr::V4(_) => {
            let socket = TcpSocket::new_v4()?;
            socket.bind((Ipv4Addr::LOCALHOST, 0).into())?;
            socket
        }
        SocketAddr::V6(_) => {
            let socket = TcpSocket::new_v6()?;
            socket.bind((Ipv6Addr::LOCALHOST, 0).into())?;
            socket
        }
    };
    Ok(socket)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    #[serde(default)]
    routes: Vec<Route>,
    #[serde(default)]
    default: Action,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Route {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path_prefix: Option<String>,
    action: Action,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Action {
    Forward(Target),
    Error { status: u16 },
    Redirect { status: u16, location: String },
}

impl Default for Action {
    fn default() -> Self {
        Self::Error { status: 404 }
    }
}

impl Action {
    fn validate(&self) -> io::Result<()> {
        match self {
            Self::Forward(target) => target.validate(),
            Self::Error { status: 400..=599 } => Ok(()),
            Self::Redirect {
                status: 301 | 302 | 303 | 307 | 308,
                location,
            } => validate_location(location),
            _ => Err(invalid("invalid HTTP error or redirect status")),
        }
    }
}

fn validate_location(value: &str) -> io::Result<()> {
    let uri: Uri = value.parse().map_err(|_| invalid("invalid redirect URI"))?;
    if !matches!(uri.scheme_str(), Some("http" | "https"))
        || !uri.authority().is_some_and(super::headers::valid_authority)
        || HeaderValue::from_str(value).is_err()
        || value.contains(['\\', '#'])
        || value.len() > 8192
    {
        return Err(invalid("redirect requires an absolute HTTP(S) URL"));
    }
    Ok(())
}

impl HttpConfig {
    pub fn validate(&self) -> io::Result<()> {
        if self.routes.len() > 256 {
            return Err(invalid("too many HTTP routes"));
        }
        if matches!(self.default, Action::Forward(_)) {
            return Err(invalid("default HTTP action must be an error or redirect"));
        }
        self.default.validate()?;
        self.routes.iter().try_for_each(Route::validate)
    }

    pub fn targets_mut(&mut self) -> impl Iterator<Item = &mut Target> {
        self.routes
            .iter_mut()
            .filter_map(|route| match &mut route.action {
                Action::Forward(target) => Some(target),
                _ => None,
            })
    }

    pub(super) fn route(&self, host: &str, path: &str) -> &Action {
        self.routes
            .iter()
            .find(|r| r.matches(host, path))
            .map_or(&self.default, |r| &r.action)
    }
}

impl Route {
    fn validate(&self) -> io::Result<()> {
        if self.path.is_some() && self.path_prefix.is_some() {
            return Err(invalid("set only one of path and path_prefix"));
        }
        if let Some(host) = &self.host
            && !super::headers::valid_host(host)
        {
            return Err(invalid("HTTP route expects a hostname without a port"));
        }
        if let Some(path) = self.path.as_ref().or(self.path_prefix.as_ref()) {
            if !super::headers::valid_path(path) || path.len() > 8192 {
                return Err(invalid("invalid HTTP route path"));
            }
        } else if self.host.is_none() {
            return Err(invalid("HTTP route needs host, path or path_prefix"));
        }
        self.action.validate()
    }

    fn matches(&self, host: &str, path: &str) -> bool {
        self.host
            .as_ref()
            .is_none_or(|name| name.eq_ignore_ascii_case(host))
            && self.path.as_deref().is_none_or(|value| path == value)
            && self.path_prefix.as_deref().is_none_or(|prefix| {
                path.strip_prefix(prefix).is_some_and(|rest| {
                    prefix.ends_with('/') || rest.is_empty() || rest.starts_with('/')
                })
            })
    }
}
