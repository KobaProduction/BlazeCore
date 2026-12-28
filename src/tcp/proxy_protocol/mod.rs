//! HAProxy PROXY v1/v2 for TCP. Trust is established only from the accepted socket.
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use ipnetwork::IpNetwork;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

mod stream;
#[cfg(test)]
mod tests;
mod v1;
mod v2;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Version {
    V1,
    V2,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(deserialize_with = "trusted_peers")]
    trusted_peers: Vec<IpNetwork>,
}

fn trusted_peers<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Vec<IpNetwork>, D::Error> {
    use serde::de::Error;
    let peers = Vec::<IpNetwork>::deserialize(input)?;
    if peers.is_empty() || peers.len() > 256 {
        return Err(D::Error::custom(
            "trusted_peers requires 1..=256 IP networks",
        ));
    }
    for net in &peers {
        if net.prefix() == 0 || net.ip() != net.network() || net.ip() != net.ip().to_canonical() {
            return Err(D::Error::custom(
                "expected a canonical non-default trusted peer network",
            ));
        }
    }
    Ok(peers)
}

impl Config {
    pub(crate) fn trusts(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.trusted_peers.iter().any(|net| net.contains(ip))
    }

    pub(super) fn authorize(&self, socket: TcpStream) -> Option<Trusted> {
        let source = socket.peer_addr().ok()?;
        self.trusts(source.ip())
            .then_some(Trusted { socket, source })
    }
}

pub(super) struct Trusted {
    socket: TcpStream,
    source: SocketAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Endpoints {
    source: SocketAddr,
    destination: SocketAddr,
}

impl Trusted {
    pub(super) async fn receive(mut self) -> io::Result<stream::Stream> {
        let local = Endpoints {
            source: self.source,
            destination: self.socket.local_addr()?,
        };
        let endpoints = tokio::time::timeout(Duration::from_secs(5), read(&mut self.socket, local))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "PROXY header timeout"))??;
        Ok(stream::Stream {
            socket: self.socket,
            endpoints,
        })
    }
}

async fn read(socket: &mut TcpStream, local: Endpoints) -> io::Result<Endpoints> {
    let mut prefix = [0; 6];
    socket.read_exact(&mut prefix).await?;
    match &prefix {
        b"PROXY " => v1::read(socket, local).await,
        b"\r\n\r\n\0\r" => v2::read(socket, local).await,
        _ => Err(invalid()),
    }
}

pub(crate) fn encode(
    version: Version,
    source: SocketAddr,
    destination: SocketAddr,
) -> io::Result<Vec<u8>> {
    if source.is_ipv4() != destination.is_ipv4() {
        return Err(invalid());
    }
    let endpoints = Endpoints {
        source,
        destination,
    };
    Ok(match version {
        Version::V1 => v1::encode(endpoints),
        Version::V2 => v2::encode(endpoints),
    })
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid TCP PROXY header")
}
