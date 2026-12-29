//! HTTP/TLS probe executor, concrete route acquisition and guarded DNS.
use std::io;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::task::Poll;
use std::time::Instant;

use blazecore_application::probe::{Failure, FailureScope, ProbeExecutor};
use blazecore_domain::probe::{Observation, StatusPolicy};
use bytes::{Buf, Bytes};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;

use super::{Generation, ProbePolicyDenied, ProbeQuery, local_failure};
use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use crate::resolver::{ResolveFuture, Resolver};
use crate::tcp::tcp_handler::TcpClientSetupResult;

mod sampling;
use sampling::BodySampler;
pub use sampling::HttpByteRange;
pub(crate) use sampling::{BODY_SAMPLE_LIMIT, BodyPrefixMismatch, BodySampling, RangeMismatch};
pub(crate) struct HttpSample {
    pub status: u16,
    pub body_bytes: Option<usize>,
}

pub(crate) enum HttpSampleEvent {
    TlsHandshake,
    Request,
    Response(u16),
    Body,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HttpVersion {
    Http1,
    Http2,
}

pub(super) struct HttpProbe<'a> {
    pub(super) generation: &'a Generation,
    pub(super) name: &'a str,
    pub(super) query: &'a ProbeQuery,
}

impl ProbeExecutor for HttpProbe<'_> {
    type Error = io::Error;

    async fn execute(&self) -> Result<Observation, Failure<io::Error>> {
        crate::control::url_test::BACKGROUND
            .scope((), super::request(self.generation, self.name, self.query))
            .await
            .map_err(|error| Failure {
                scope: if local_failure(&error) {
                    FailureScope::Local
                } else {
                    FailureScope::Remote
                },
                error,
            })
    }
}

pub(super) async fn request_with_tls_config(
    generation: &Generation,
    name: &str,
    query: &ProbeQuery,
    tls_config: impl FnOnce() -> rustls::ClientConfig,
) -> io::Result<Observation> {
    let resolver = resolve_probe(generation, query)?;
    let chain = generation.probes.connector(&generation.catalog, name)?;
    let started = Instant::now();
    let target = resolver.target.clone();
    let resolver: Arc<dyn Resolver> = Arc::new(resolver);
    // A group probe nests this dial inside the scheduler, deadline and epoch guards.
    let setup = Box::pin(chain.connect_tcp(target.into(), &resolver)).await?;
    let response = request_http_sample(
        setup,
        &query.url,
        HttpVersion::Http1,
        BodySampling::Head,
        tls_config,
        |_| {},
    )
    .await?;
    Ok(measurement(started, query, response.status))
}

fn measurement(started: Instant, query: &ProbeQuery, status: u16) -> Observation {
    Observation {
        delay: started.elapsed().as_millis().clamp(1, u16::MAX as u128) as u16,
        satisfied: StatusPolicy::new(&query.expected).accepts(status),
        status: Some(status),
    }
}
fn resolve_probe(generation: &Generation, query: &ProbeQuery) -> io::Result<ProbeResolver> {
    ProbeResolver::for_query(
        generation.probes.resolver.clone(),
        &generation.probes.forbidden,
        query,
    )
}
pub(crate) async fn request_http_sample(
    setup: TcpClientSetupResult,
    url: &url::Url,
    version: HttpVersion,
    sampling: BodySampling<'_>,
    tls_config: impl FnOnce() -> rustls::ClientConfig,
    mut observe: impl FnMut(HttpSampleEvent),
) -> io::Result<HttpSample> {
    let stream = open_stream(setup, url, version, tls_config, &mut observe).await?;
    request_handshaken_http_sample(stream, url, version, sampling, observe).await
}

pub(super) async fn open_stream(
    setup: TcpClientSetupResult,
    url: &url::Url,
    version: HttpVersion,
    tls_config: impl FnOnce() -> rustls::ClientConfig,
    mut observe: impl FnMut(HttpSampleEvent),
) -> io::Result<Box<dyn AsyncStream>> {
    if setup
        .early_data
        .as_ref()
        .is_some_and(|bytes| !bytes.is_empty())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsolicited probe data",
        ));
    }
    if url.scheme() != "https" {
        return Ok(setup.client_stream);
    }
    observe(HttpSampleEvent::TlsHandshake);
    let connection = tls_connection(url, version, tls_config)?;
    negotiate(setup, connection, version).await
}
fn tls_connection(
    url: &url::Url,
    version: HttpVersion,
    tls_config: impl FnOnce() -> rustls::ClientConfig,
) -> io::Result<rustls::ClientConnection> {
    let host = url
        .host_str()
        .expect("probe URL is validated")
        .trim_start_matches('[')
        .trim_end_matches(']');
    let server =
        rustls::pki_types::ServerName::try_from(host.to_owned()).map_err(io::Error::other)?;
    let mut config = tls_config();
    if version == HttpVersion::Http2 {
        config.alpn_protocols = vec![b"h2".to_vec()];
    }
    rustls::ClientConnection::new(Arc::new(config), server).map_err(io::Error::other)
}
async fn negotiate(
    setup: TcpClientSetupResult,
    connection: rustls::ClientConnection,
    version: HttpVersion,
) -> io::Result<Box<dyn AsyncStream>> {
    let stream = crate::crypto::CryptoTlsStream::handshake(
        setup.client_stream,
        crate::crypto::TlsConnection::new(connection),
        crate::crypto::TlsReadMode::Stream,
        &[],
    )
    .await?;
    if version == HttpVersion::Http2 && stream.alpn_protocol() != Some(b"h2") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "TLS peer did not negotiate HTTP/2 (h2)",
        ));
    }
    Ok(Box::new(stream))
}

pub(crate) async fn request_handshaken_http_sample(
    stream: Box<dyn AsyncStream>,
    url: &url::Url,
    version: HttpVersion,
    sampling: BodySampling<'_>,
    mut observe: impl FnMut(HttpSampleEvent),
) -> io::Result<HttpSample> {
    observe(HttpSampleEvent::Request);
    if version == HttpVersion::Http2 {
        return request_http2_sample(stream, url, sampling, observe).await;
    }

    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(http1_io_error)?;
    let request = http1_request(url, sampling)?;
    let response = http1_response(sender, request, sampling, observe);
    tokio::pin!(response);
    // Poll the transport inline so cancellation also drops the body and connection.
    tokio::select! {
        biased;
        _response = &mut response => _response,
        _ = connection => response.await,
    }
}
fn http1_request(
    url: &url::Url,
    sampling: BodySampling<'_>,
) -> io::Result<hyper::Request<Empty<Bytes>>> {
    let path = &url[url::Position::BeforePath..url::Position::AfterQuery];
    let authority = &url[url::Position::BeforeHost..url::Position::AfterPort];
    let request = hyper::Request::builder()
        .method(sampling.method())
        .uri(if path.is_empty() { "/" } else { path })
        .header("Host", authority)
        .header("Connection", "close");
    sampling
        .request_headers(request)
        .body(Empty::<Bytes>::new())
        .map_err(io::Error::other)
}
async fn http1_response(
    mut sender: hyper::client::conn::http1::SendRequest<Empty<Bytes>>,
    request: hyper::Request<Empty<Bytes>>,
    sampling: BodySampling<'_>,
    mut observe: impl FnMut(HttpSampleEvent),
) -> io::Result<HttpSample> {
    let mut response = sender.send_request(request).await.map_err(http1_io_error)?;
    let status = response.status().as_u16();
    observe(HttpSampleEvent::Response(status));
    sampling.validate_response(response.status(), response.headers())?;
    let body_bytes = if let Some(sampler) = sampling.sampler() {
        observe(HttpSampleEvent::Body);
        Some(sample_body(response.body_mut(), sampler).await?)
    } else {
        None
    };
    Ok(HttpSample { status, body_bytes })
}
fn http1_io_error(error: hyper::Error) -> io::Error {
    use std::error::Error;

    let mut cause: Option<&(dyn Error + 'static)> = Some(&error);
    while let Some(source) = cause {
        if source
            .downcast_ref::<hyper::Error>()
            .is_some_and(hyper::Error::is_incomplete_message)
        {
            return io::Error::new(io::ErrorKind::UnexpectedEof, error);
        }
        if let Some(io_error) = source.downcast_ref::<io::Error>()
            && transport_closed(io_error.kind())
        {
            return io::Error::new(io_error.kind(), error);
        }
        cause = source.source();
    }
    io::Error::other(error)
}
fn transport_closed(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
    )
}
async fn request_http2_sample(
    stream: Box<dyn AsyncStream>,
    url: &url::Url,
    sampling: BodySampling<'_>,
    observe: impl FnMut(HttpSampleEvent),
) -> io::Result<HttpSample> {
    let (sender, connection) = h2::client::Builder::new()
        .enable_push(false)
        .handshake::<_, Bytes>(stream)
        .await
        .map_err(http2_io_error)?;
    let request = http2_request(url, sampling)?;
    let response = http2_response(sender, request, sampling, observe);
    drive_http2(response, connection).await
}
fn http2_request(url: &url::Url, sampling: BodySampling<'_>) -> io::Result<http::Request<()>> {
    let request = http::Request::builder()
        .method(sampling.method())
        .version(http::Version::HTTP_2)
        .uri(url.as_str());
    sampling
        .request_headers(request)
        .body(())
        .map_err(io::Error::other)
}
async fn http2_response(
    sender: h2::client::SendRequest<Bytes>,
    request: http::Request<()>,
    sampling: BodySampling<'_>,
    mut observe: impl FnMut(HttpSampleEvent),
) -> io::Result<HttpSample> {
    let mut sender = sender.ready().await.map_err(http2_io_error)?;
    let (response, _) = sender.send_request(request, true).map_err(http2_io_error)?;
    let response = response.await.map_err(http2_io_error)?;
    let status = response.status().as_u16();
    observe(HttpSampleEvent::Response(status));
    sampling.validate_response(response.status(), response.headers())?;
    let body_bytes = if let Some(sampler) = sampling.sampler() {
        observe(HttpSampleEvent::Body);
        Some(sample_http2_body(response.into_body(), sampler).await?)
    } else {
        None
    };
    Ok(HttpSample { status, body_bytes })
}
async fn drive_http2(
    response: impl std::future::Future<Output = io::Result<HttpSample>>,
    connection: impl std::future::Future<Output = Result<(), h2::Error>>,
) -> io::Result<HttpSample> {
    tokio::pin!(response);
    tokio::select! {
        biased;
        _result = &mut response => _result,
        _driver = connection => {
            // The final driver poll can deliver a response before closing.
            if let Poll::Ready(result) = futures::poll!(&mut response) {
                return result;
            }
            _driver.map_err(http2_io_error)?;
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "HTTP/2 connection closed before the response completed",
            ))
        },
    }
}

fn http2_io_error(error: h2::Error) -> io::Error {
    if error.is_io() {
        return error.into_io().expect("HTTP/2 error contains an I/O cause");
    }
    io::Error::other(error)
}

async fn sample_http2_body(
    mut body: h2::RecvStream,
    mut sampler: BodySampler<'_>,
) -> io::Result<usize> {
    while let Some(data) = body.data().await {
        let data = data.map_err(http2_io_error)?;
        body.flow_control()
            .release_capacity(data.len())
            .map_err(http2_io_error)?;
        if let Some(count) = sampler.observe(data)? {
            return Ok(count);
        }
    }
    sampler.finish()
}

async fn sample_body(
    body: &mut hyper::body::Incoming,
    mut sampler: BodySampler<'_>,
) -> io::Result<usize> {
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(http1_io_error)?;
        if let Ok(data) = frame.into_data()
            && let Some(count) = sampler.observe(data)?
        {
            return Ok(count);
        }
    }
    sampler.finish()
}

#[derive(Debug, Clone)]
pub(super) struct ProbeResolver {
    pub(super) inner: Arc<dyn Resolver>,
    pub(super) target: NetLocation,
    pub(super) forbidden_ranges: Vec<ipnetwork::IpNetwork>,
    pub(super) denied: fn(IpAddr) -> bool,
}

impl ProbeResolver {
    pub(super) fn for_query(
        inner: Arc<dyn Resolver>,
        forbidden_ranges: &[ipnetwork::IpNetwork],
        query: &ProbeQuery,
    ) -> io::Result<Self> {
        let host = query
            .url
            .host_str()
            .unwrap()
            .trim_start_matches('[')
            .trim_end_matches(']');
        let target = NetLocation::new(
            crate::address::parse_address(host)?,
            query.url.port_or_known_default().unwrap(),
        );
        let resolver = Self {
            inner,
            target,
            forbidden_ranges: forbidden_ranges.to_vec(),
            denied: forbidden,
        };
        if let Some(address) = resolver.target.to_socket_addr_nonblocking() {
            resolver.check(&[address])?;
        }
        Ok(resolver)
    }

    fn check(&self, addresses: &[std::net::SocketAddr]) -> io::Result<()> {
        if addresses.is_empty()
            || addresses.iter().any(|address| {
                (self.denied)(address.ip())
                    || self
                        .forbidden_ranges
                        .iter()
                        .any(|range| range.contains(address.ip().to_canonical()))
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                ProbePolicyDenied,
            ));
        }
        Ok(())
    }

    fn scoped(&self, inner: Arc<dyn Resolver>) -> Arc<dyn Resolver> {
        Arc::new(Self {
            inner,
            ..self.clone()
        })
    }

    fn guard(&self, location: &NetLocation, resolve: ResolveFuture, family: bool) -> ResolveFuture {
        if location != &self.target {
            return resolve;
        }
        let policy = self.clone();
        Box::pin(async move {
            let addresses = resolve.await?;
            if !family || !addresses.is_empty() {
                policy.check(&addresses)?;
            }
            Ok(addresses)
        })
    }
}

impl Resolver for ProbeResolver {
    fn network_epoch(&self) -> u64 {
        self.inner.network_epoch()
    }

    fn route_resolver(&self, route: crate::dns::DnsRoute) -> Option<Arc<dyn Resolver>> {
        self.inner
            .route_resolver(route)
            .map(|inner| self.scoped(inner))
    }

    fn proxy_bootstrap(&self) -> Option<Arc<dyn Resolver>> {
        self.inner.proxy_bootstrap().map(|inner| self.scoped(inner))
    }

    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        self.guard(location, self.inner.resolve_location(location), false)
    }

    fn resolve_family(&self, location: &NetLocation, ipv6: bool) -> ResolveFuture {
        self.guard(location, self.inner.resolve_family(location, ipv6), true)
    }
}

pub(super) fn forbidden(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => {
            ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_broadcast()
                || matches!(ip.octets(), [198, 18 | 19, _, _])
        }
        IpAddr::V6(ip) => {
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
        }
    }
}

#[cfg(test)]
mod tests;
