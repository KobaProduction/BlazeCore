use super::{Limits, MAX_BYTES};
use crate::async_stream::AsyncStream;
use crate::config::GlobalLimits;
use crate::crypto::{CryptoTlsStream, TlsConnection, TlsReadMode};
use crate::dns::DnsRegistry;
use crate::rule_set::{ResolvedDownload as Download, ResolvedRuleSource as RuleSource};
use crate::rules::invalid;
use bytes::Bytes;
use http::{Request, StatusCode, Uri, header};
use http_body_util::{BodyExt, Empty};
use hyper::body::Body;
use hyper_util::rt::TokioIo;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::time::timeout;

const MAX_HEADER_COUNT: usize = 64;
const MAX_HEADER_BYTES: usize = 32 * 1024;

#[derive(Clone, Default)]
pub(super) struct DownloadState {
    indices: Vec<u32>,
}

struct DownloadAttempt<'a> {
    chain: crate::client_proxy_chain::ClientProxyChain,
    state: &'a mut DownloadState,
}

impl Drop for DownloadAttempt<'_> {
    fn drop(&mut self) {
        // Failed and cancelled attempts still advance rotation; connectors remain transient.
        self.state.indices = self.chain.tcp_selection_indices();
    }
}

fn target(url: &url::Url) -> io::Result<crate::address::NetLocation> {
    use crate::address::{Address, NetLocation};
    let port = url
        .port_or_known_default()
        .ok_or_else(|| invalid("missing URL port"))?;
    match url.host().ok_or_else(|| invalid("missing URL host"))? {
        url::Host::Domain(name) => Ok(NetLocation::new(Address::Hostname(name.to_owned()), port)),
        url::Host::Ipv4(ip) => Ok(NetLocation::from_ip_addr(ip.into(), port)),
        url::Host::Ipv6(ip) => Ok(NetLocation::from_ip_addr(ip.into(), port)),
    }
}

fn overlaps_synthetic(dns: &DnsRegistry, ip: IpAddr) -> bool {
    dns.forbidden_ranges()
        .iter()
        .any(|range| range.contains(ip.to_canonical()))
}

pub(super) fn validate_literal_endpoints(
    url: &url::Url,
    download: &Download,
    dns: &DnsRegistry,
) -> io::Result<()> {
    if target(url)?
        .to_socket_addr_nonblocking()
        .is_some_and(|target| overlaps_synthetic(dns, target.ip()))
    {
        return Err(invalid(
            "rule download destination overlaps a synthetic endpoint",
        ));
    }
    validate_proxy_endpoints(download, dns)
}
fn validate_proxy_endpoints(download: &Download, dns: &DnsRegistry) -> io::Result<()> {
    for hop in download.client_chain.hops.iter() {
        for client in crate::config::composition::clients(hop)
            .flat_map(crate::config::resolved_visit::client_tree)
        {
            let alternate = crate::xhttp::connector::download_endpoint(&client.protocol);
            let overlaps = std::iter::once(&client.address)
                .chain(alternate)
                .filter_map(crate::address::NetLocation::to_socket_addr_nonblocking)
                .any(|addr| overlaps_synthetic(dns, addr.ip()));
            if overlaps {
                return Err(invalid("rule download proxy overlaps a synthetic endpoint"));
            }
        }
    }
    Ok(())
}

async fn connect(
    url: &url::Url,
    download: &Download,
    dns: &DnsRegistry,
    global: GlobalLimits,
    state: &mut DownloadState,
) -> io::Result<Box<dyn AsyncStream>> {
    validate_literal_endpoints(url, download, dns)?;
    let host = match url.host().ok_or_else(|| invalid("missing URL host"))? {
        url::Host::Domain(name) => name.to_owned(),
        url::Host::Ipv4(ip) => ip.to_string(),
        url::Host::Ipv6(ip) => ip.to_string(),
    };
    let resolver = dns.rule_bootstrap(&download.bootstrap_url).await?;
    let targets = resolve(url, &resolver, dns).await?;
    let attempt = DownloadAttempt::start(download, dns, global, &resolver, state)?;
    let tcp = attempt.dial(targets, &resolver).await?;
    if url.scheme() == "https" {
        handshake(tcp, dns, host).await
    } else {
        Ok(Box::new(tcp))
    }
}
type Resolver = Arc<dyn crate::resolver::Resolver>;
type Stream = crate::prepend_stream::PrependStream<Box<dyn AsyncStream>>;
async fn resolve(
    url: &url::Url,
    resolver: &Resolver,
    dns: &DnsRegistry,
) -> io::Result<Vec<std::net::SocketAddr>> {
    let target = target(url)?;
    let targets = crate::resolver::resolve_addresses(resolver, &target)
        .await
        .map_err(|_| invalid("rule download bootstrap lookup failed"))?;
    if targets
        .iter()
        .any(|target| overlaps_synthetic(dns, target.ip()))
    {
        return Err(invalid(
            "rule download destination overlaps a synthetic endpoint",
        ));
    }
    Ok(targets)
}
impl<'a> DownloadAttempt<'a> {
    fn start(
        download: &Download,
        dns: &DnsRegistry,
        global: GlobalLimits,
        resolver: &Resolver,
        state: &'a mut DownloadState,
    ) -> io::Result<Self> {
        let mut chain = dns.client_transports().build_chain(
            download.client_chain.hops.clone(),
            resolver.clone(),
            global,
        )?;
        if !state.indices.is_empty() {
            chain.restore_tcp_selection_indices(&state.indices);
        }
        Ok(Self { chain, state })
    }
    async fn dial(
        &self,
        targets: Vec<std::net::SocketAddr>,
        resolver: &Resolver,
    ) -> io::Result<Stream> {
        let chain = &self.chain;
        let connected =
            crate::tcp::socket_connector_impl::connect_tcp_candidates(targets, |target| {
                let target = crate::address::NetLocation::from_ip_addr(target.ip(), target.port());
                Ok(chain.connect_tcp_pinned(target.into(), resolver))
            })
            .await
            .map_err(|_| invalid("configured rule download chain failed"))?;
        let tcp = crate::prepend_stream::PrependStream::new(
            connected.client_stream,
            connected.early_data.map(Vec::into_boxed_slice),
        );
        Ok(tcp)
    }
}
fn tls_connection(dns: &DnsRegistry, host: String) -> io::Result<rustls::ClientConnection> {
    let config =
        crate::rustls_config_util::create_dns_client_config_at(dns.runtime_clock().time_provider());
    let name = rustls::pki_types::ServerName::try_from(host)
        .map_err(|_| invalid("invalid TLS server name"))?;
    rustls::ClientConnection::new(Arc::new(config), name).map_err(|_| invalid("TLS setup failed"))
}
async fn handshake(
    tcp: Stream,
    dns: &DnsRegistry,
    host: String,
) -> io::Result<Box<dyn AsyncStream>> {
    let connection = tls_connection(dns, host)?;
    Ok(Box::new(
        CryptoTlsStream::handshake(
            tcp,
            TlsConnection::new(connection),
            TlsReadMode::Stream,
            &[],
        )
        .await
        .map_err(|_| invalid("TLS certificate verification or handshake failed"))?,
    ))
}

pub(super) async fn download(
    source: &RuleSource,
    dns: &DnsRegistry,
    global: GlobalLimits,
    limits: Limits,
    state: &mut DownloadState,
) -> io::Result<(Vec<u8>, blake3::Hash)> {
    let url = source
        .parsed_url()?
        .ok_or_else(|| invalid("remote URL required"))?;
    let download = source
        .download
        .as_ref()
        .ok_or_else(|| invalid("download policy required"))?;
    let stream = timeout(limits.connect, connect(&url, download, dns, global, state))
        .await
        .map_err(|_| invalid("connect/DNS/TLS deadline exceeded"))??;

    exchange(stream, &url, limits).await
}
fn build_request(url: &url::Url) -> io::Result<Request<Empty<Bytes>>> {
    let uri: Uri = url
        .as_str()
        .parse()
        .map_err(|_| invalid("invalid HTTP URL"))?;
    Request::builder()
        .uri(uri.path_and_query().unwrap().as_str())
        .header(header::HOST, uri.authority().unwrap().as_str())
        .header(header::ACCEPT_ENCODING, "identity")
        .header(header::CONNECTION, "close")
        .body(Empty::<Bytes>::new())
        .map_err(|_| invalid("invalid HTTP request"))
}
type Response = http::Response<hyper::body::Incoming>;
type Sender = hyper::client::conn::http1::SendRequest<Empty<Bytes>>;
async fn exchange(
    stream: Box<dyn AsyncStream>,
    url: &url::Url,
    limits: Limits,
) -> io::Result<(Vec<u8>, blake3::Hash)> {
    let (sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_headers(MAX_HEADER_COUNT)
        .max_buf_size(MAX_HEADER_BYTES)
        .handshake(TokioIo::new(stream))
        .await
        .map_err(|_| invalid("HTTP handshake failed"))?;
    let receive = receive(sender, build_request(url)?, limits);
    // Drive HTTP in this future, so timeout/cancellation drops the socket too.
    tokio::pin!(receive);
    tokio::select! {
        biased;
        _received = &mut receive => _received,
        _ = connection => receive.await,
    }
}
async fn receive(
    mut sender: Sender,
    request: Request<Empty<Bytes>>,
    limits: Limits,
) -> io::Result<(Vec<u8>, blake3::Hash)> {
    let response = timeout(limits.idle, sender.send_request(request))
        .await
        .map_err(|_| invalid("HTTP header deadline exceeded"))?
        .map_err(|_| invalid("invalid or oversized HTTP response headers"))?;
    if response.status() != StatusCode::OK {
        return Err(invalid(format!(
            "HTTP status {} rejected",
            response.status().as_u16()
        )));
    }
    validate_headers(&response)?;
    read_body(response, limits).await
}
fn validate_headers(response: &Response) -> io::Result<()> {
    let headers = response.headers();
    let header_bytes = headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
        .sum::<usize>();
    if headers.len() > MAX_HEADER_COUNT || header_bytes > MAX_HEADER_BYTES {
        return Err(invalid("oversized HTTP response headers"));
    }
    if headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .any(|value| value != "identity")
    {
        return Err(invalid("HTTP content encoding unsupported; serve identity"));
    }
    Ok(())
}
fn check_length(current: usize, added: usize, length: Option<u64>) -> io::Result<()> {
    let bytes = (current as u64)
        .checked_add(added as u64)
        .ok_or_else(|| invalid("body size overflow"))?;
    if bytes > MAX_BYTES || length.is_some_and(|length| bytes > length) {
        return Err(invalid("download exceeds byte limit"));
    }
    Ok(())
}
async fn read_body(response: Response, limits: Limits) -> io::Result<(Vec<u8>, blake3::Hash)> {
    let length = checked_size(&response)?;

    let mut body = response.into_body();
    let mut output = Vec::new();
    let mut digest = blake3::Hasher::new();
    while let Some(data) = next_data(&mut body, limits).await? {
        check_length(output.len(), data.len(), length)?;
        output.extend_from_slice(&data);
        digest.update(&data);
    }
    if output.is_empty() || length.is_some_and(|length| output.len() as u64 != length) {
        return Err(invalid("truncated HTTP body"));
    }
    Ok((output, digest.finalize()))
}
async fn next_data(body: &mut hyper::body::Incoming, limits: Limits) -> io::Result<Option<Bytes>> {
    let Some(frame) = timeout(limits.idle, body.frame())
        .await
        .map_err(|_| invalid("HTTP body idle deadline exceeded"))?
    else {
        return Ok(None);
    };
    frame
        .map_err(|_| invalid("invalid or truncated HTTP body"))?
        .into_data()
        .map(Some)
        .map_err(|_| invalid("HTTP trailers unsupported"))
}
fn checked_size(response: &Response) -> io::Result<Option<u64>> {
    let length = response.body().size_hint().exact();
    if length.is_some_and(|length| length == 0 || length > MAX_BYTES) {
        return Err(invalid("download size outside permitted range"));
    }
    Ok(length)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_targets_preserve_host_and_port_without_reparsing_authorities() {
        for (raw, address, port) in [
            ("http://[::1]:8080/rules", "::1", 8080),
            (
                "http://[2001:db8::1:8080]:9090/rules",
                "2001:db8::1:8080",
                9090,
            ),
            ("https://[::ffff:192.0.2.1]/rules", "::ffff:192.0.2.1", 443),
            ("https://example.com:8443/rules", "example.com", 8443),
            ("http://192.0.2.1/rules", "192.0.2.1", 80),
        ] {
            let location = target(&url::Url::parse(raw).unwrap()).unwrap();
            assert_eq!(
                location.address(),
                &crate::address::parse_address(address).unwrap()
            );
            assert_eq!(location.port(), port, "{raw}");
        }
    }
}
