//! An ephemeral route, never published to the session's ingress table.
use super::{
    ClientTransportFactory, ProbeState,
    executor::{HttpVersion, open_stream},
};
use crate::{
    address::NetLocation,
    client_proxy_selector::{ClientProxySelector, ConnectDecision, IngressTarget},
    config::{ConfigCandidate, ResolvedConfig},
    dns::{DnsRegistry, TunProtection},
    resolver::Resolver,
    tcp::tcp_client_handler_factory::create_tcp_client_proxy_selector_for_workers as create_selector,
};
use bytes::{Buf, Bytes};
use futures::future::{Either, select};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io,
    sync::Arc,
    time::{Duration, Instant},
};
use url::Url;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    config: Value,
    method: Method,
    url: String,
    timeout_ms: u64,
    attempts: usize,
    warmup: bool,
    reuse: bool,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Method {
    Tcp,
    Head,
    Get,
    Icmp,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    member: String,
    url: String,
    timeout_ms: u64,
}

impl ProbeState {
    pub(crate) async fn profile(&self, catalog: &super::Catalog, body: &[u8]) -> Value {
        if let Ok(request) = serde_json::from_slice::<Observation>(body) {
            return response(self.observe(catalog, request).await);
        }
        let factory =
            ClientTransportFactory::new(&self.resources, self.workers, &self.clock, &self.egress);
        execute(body, &factory, &self.forbidden).await
    }

    async fn observe(
        &self,
        catalog: &super::Catalog,
        request: Observation,
    ) -> io::Result<Vec<u64>> {
        use super::executor::ProbeResolver;
        let query = request.query()?;
        query.validate_automatic_target()?;
        let resolver = ProbeResolver::for_query(self.resolver.clone(), &self.forbidden, &query)?;
        let target = resolver.target.clone();
        let resolver: Arc<dyn Resolver> = Arc::new(resolver);
        let connector = self.connector(catalog, &request.member)?;
        let started = Instant::now();
        // Xray observatory accepts any status, and measures only through response headers.
        tokio::time::timeout(query.timeout, async {
            let setup = connector.connect_tcp(target.into(), &resolver).await?;
            self.observe_headers(setup, &query.url).await
        })
        .await
        .map_err(|_| io::ErrorKind::TimedOut)??;
        Ok(vec![started.elapsed().as_micros().max(1) as u64])
    }
    async fn observe_headers(
        &self,
        setup: crate::tcp::tcp_handler::TcpClientSetupResult,
        url: &Url,
    ) -> io::Result<super::HttpSample> {
        use super::executor::{BodySampling, request_http_sample};
        request_http_sample(
            setup,
            url,
            HttpVersion::Http1,
            BodySampling::GetHeaders,
            || crate::rustls_config_util::create_dns_client_config_at(self.clock.time_provider()),
            |_| {},
        )
        .await
    }
}
impl Observation {
    fn query(&self) -> io::Result<super::ProbeQuery> {
        super::ProbeQuery::parse(
            &[
                ("url".into(), self.url.clone()),
                ("timeout".into(), self.timeout_ms.to_string()),
            ]
            .into(),
            false,
        )
    }
}

pub(crate) async fn execute(
    body: &[u8],
    factory: &ClientTransportFactory<'_>,
    forbidden: &[ipnetwork::IpNetwork],
) -> Value {
    let Ok(request) = serde_json::from_slice::<Request>(body) else {
        return json!({"status":"invalid"});
    };
    response(request.run(factory, forbidden).await)
}

fn response(result: io::Result<Vec<u64>>) -> Value {
    match result {
        Ok(samples) => json!({"status":"ok","micros":samples}),
        Err(error) => json!({"status":match error.kind() {
            io::ErrorKind::TimedOut => "timeout",
            io::ErrorKind::NotConnected => "not_reusable",
            io::ErrorKind::Unsupported => "unsupported",
            io::ErrorKind::PermissionDenied => "blocked",
            io::ErrorKind::InvalidInput => "invalid",
            _ => "failed"
        }}),
    }
}

type Sender = hyper::client::conn::http1::SendRequest<Empty<Bytes>>;
type Driver = futures::future::BoxFuture<'static, io::Result<()>>;
struct Connection {
    sender: Sender,
    driver: Driver,
}

struct Route<'a> {
    selector: Arc<ClientProxySelector>,
    resolver: Arc<dyn Resolver>,
    wireguard: &'a crate::wireguard::Prepared,
    url: Url,
    clock: &'a Arc<crate::clock::RuntimeClock>,
}
fn has_credentials_or_fragment(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some() || url.fragment().is_some()
}
fn check_source(input: &Value) -> io::Result<()> {
    let root = input.as_object().ok_or(io::ErrorKind::InvalidInput)?;
    if root.keys().any(|key| {
        !matches!(
            key.as_str(),
            "version"
                | "inbounds"
                | "outbounds"
                | "routing"
                | "settings"
                | "dns"
                | "chains"
                | "groups"
                | "rule_sets"
        )
    }) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(())
}
impl Request {
    fn target(&self) -> io::Result<Url> {
        let url = Url::parse(&self.url).map_err(|_| io::ErrorKind::InvalidInput)?;
        if !(1..=32).contains(&self.attempts)
            || !(1..=120000).contains(&self.timeout_ms)
            || url.host().is_none()
            || url.port_or_known_default().is_none()
            || !matches!(url.scheme(), "https" | "http" | "tcp")
            || (url.scheme() == "tcp" && matches!(self.method, Method::Get | Method::Head))
            || has_credentials_or_fragment(&url)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(url)
    }

    async fn run(
        self,
        factory: &ClientTransportFactory<'_>,
        forbidden: &[ipnetwork::IpNetwork],
    ) -> io::Result<Vec<u64>> {
        let url = self.target()?;
        let mut validated = self.compile(factory).await?;
        let [ResolvedConfig::Server(server)] = validated.configs.as_slice() else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let rules = server.rules.clone().into_vec();
        let server_dns = server.dns.clone();
        let (wg, mut dns) = Self::prepare(&mut validated, forbidden, factory).await?;
        let resolver = dns.get_for_server(server_dns.as_ref());
        let selector = create_selector(rules, resolver.clone(), factory)?;
        let route = Route {
            selector: Arc::new(selector),
            resolver,
            wireguard: &wg,
            url,
            clock: factory.clock(),
        };
        self.run_route(route, &mut dns).await
    }
    async fn compile(
        &self,
        factory: &ClientTransportFactory<'_>,
    ) -> io::Result<crate::config::ValidatedConfigs> {
        check_source(&self.config)?;
        let source = ConfigCandidate::embedded(self.config.to_string()).await?;
        let candidate = ConfigCandidate::from_active_source(source).await?;
        crate::config::compile_for_runtime(
            candidate.configs,
            None,
            false,
            factory.workers(),
            crate::xhttp::browser::Dialer::Native,
        )
        .await
    }
    async fn prepare(
        validated: &mut crate::config::ValidatedConfigs,
        forbidden: &[ipnetwork::IpNetwork],
        factory: &ClientTransportFactory<'_>,
    ) -> io::Result<(crate::wireguard::Prepared, DnsRegistry)> {
        let wg =
            crate::wireguard::Prepared::for_reload(validated, forbidden, factory, None).await?;
        wg.validate_probe()?;
        let dns = DnsRegistry::prepare_validated(
            validated,
            None,
            TunProtection {
                endpoints: &[],
                protect_endpoints: false,
            },
            factory,
        )
        .await?;
        Ok((wg, dns))
    }
    async fn run_route(&self, route: Route<'_>, dns: &mut DnsRegistry) -> io::Result<Vec<u64>> {
        let mut running = crate::wireguard::Running::default();
        let result = match route.wireguard.start(dns, &mut running).await {
            Ok(()) => self.measure(route).await,
            Err(error) => Err(error),
        };
        running.stop().await;
        result
    }

    async fn measure(&self, route: Route<'_>) -> io::Result<Vec<u64>> {
        let mut connection = None;
        let mut samples = Vec::with_capacity(self.attempts);
        let timeout = Duration::from_millis(self.timeout_ms);
        for index in 0..self.attempts + usize::from(self.warmup) {
            let duration =
                tokio::time::timeout(timeout, route.sample(self.method, timeout, &mut connection))
                    .await
                    .map_err(|_| io::ErrorKind::TimedOut)??;
            if !self.warmup || index > 0 {
                samples.push(duration.as_micros().max(1) as u64);
            }
            if !self.reuse {
                connection = None;
            }
        }
        Ok(samples)
    }
}

impl Route<'_> {
    async fn connect(&self) -> io::Result<crate::tcp::tcp_handler::TcpClientSetupResult> {
        let target = self.destination()?;
        let IngressTarget::Forward(input) = self.selector.prepare(target.into())? else {
            return Err(io::ErrorKind::PermissionDenied.into());
        };
        let route = self
            .selector
            .judge_prepared(input, None, &self.resolver)
            .await?;
        let ConnectDecision::Allow {
            chain_group,
            remote_location,
        } = route.decision
        else {
            return Err(io::ErrorKind::PermissionDenied.into());
        };
        chain_group
            .connect_tcp(remote_location, &self.resolver)
            .await
    }

    async fn sample(
        &self,
        method: Method,
        timeout: Duration,
        connection: &mut Option<Connection>,
    ) -> io::Result<Duration> {
        let start = Instant::now();
        match method {
            Method::Tcp => {
                self.connect().await?;
            }
            Method::Icmp => return self.echo(timeout).await,
            Method::Head | Method::Get => self.http_sample(method, connection).await?,
        }
        Ok(start.elapsed())
    }
    fn destination(&self) -> io::Result<NetLocation> {
        NetLocation::from_str(
            self.url.host_str().unwrap(),
            self.url.port_or_known_default(),
        )
    }
    async fn echo(&self, timeout: Duration) -> io::Result<Duration> {
        self.wireguard
            .probe_echo(
                self.url
                    .host_str()
                    .unwrap()
                    .trim_matches(['[', ']'])
                    .parse()
                    .map_err(|_| io::ErrorKind::InvalidInput)?,
                timeout,
            )
            .await
    }
    async fn http_sample(
        &self,
        method: Method,
        connection: &mut Option<Connection>,
    ) -> io::Result<()> {
        if connection.is_none() {
            *connection = Some(self.http().await?);
        }
        let Connection { sender, driver } = connection.as_mut().unwrap();
        let request = self.send_ready(method, sender);
        tokio::pin!(request);
        match select(request, &mut *driver).await {
            Either::Left((result, _)) => result?,
            Either::Right((done, request)) => {
                done?;
                *driver = Box::pin(std::future::pending());
                request.await?;
            }
        }
        Ok(())
    }
    async fn send_ready(&self, method: Method, sender: &mut Sender) -> io::Result<()> {
        sender
            .ready()
            .await
            .map_err(|_| io::ErrorKind::NotConnected)?;
        self.request(method, sender).await
    }
    // For inspected routes, feed the real HTTP prelude or TLS ClientHello
    // through the same preparation path as an ingress, without a listener.
    async fn http_path(
        &self,
    ) -> io::Result<(crate::tcp::tcp_handler::TcpClientSetupResult, Driver)> {
        use crate::tcp::{ingress::PreparedTcp, tcp_handler::TcpClientSetupResult};
        let target = self.destination()?;
        let prepared = PreparedTcp::new(&self.selector, target, Vec::new())?;
        if !prepared.needs_sniff_read() {
            return Ok((self.connect().await?, Box::pin(std::future::pending())));
        }
        let (client, peer) = tokio::io::duplex(64 * 1024);
        let relay = self.relay(prepared, peer);
        Ok((
            TcpClientSetupResult {
                client_stream: Box::new(client),
                early_data: None,
            },
            relay,
        ))
    }
    fn relay(
        &self,
        prepared: crate::tcp::ingress::PreparedTcp,
        mut peer: tokio::io::DuplexStream,
    ) -> Driver {
        use tokio::io::AsyncWriteExt;
        let selector = self.selector.clone();
        let resolver = self.resolver.clone();
        Box::pin(async move {
            let inspected = prepared.inspect(&mut peer).await?;
            let route = inspected.evaluate(&selector, &resolver).await?;
            let mut routed = route.connect(&resolver).await?;
            let mut setup = routed.setup.take().ok_or(io::ErrorKind::PermissionDenied)?;
            if routed.is_local_dns || unsolicited(&setup) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            setup.client_stream.write_all(&routed.prefix).await?;
            setup.client_stream.flush().await?;
            tokio::io::copy_bidirectional(&mut peer, &mut setup.client_stream).await?;
            Ok(())
        })
    }
    async fn http(&self) -> io::Result<Connection> {
        let (setup, mut relay) = self.http_path().await?;
        let stream = self.handshake(setup, &mut relay).await?;
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        let driver = Box::pin(async move {
            tokio::pin!(connection);
            match select(connection, relay).await {
                Either::Left((result, _)) => result.map_err(io::Error::other),
                Either::Right((result, _)) => result,
            }
        });
        Ok(Connection { sender, driver })
    }
    async fn handshake(
        &self,
        setup: crate::tcp::tcp_handler::TcpClientSetupResult,
        relay: &mut Driver,
    ) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
        let handshake = open_stream(
            setup,
            &self.url,
            HttpVersion::Http1,
            || crate::rustls_config_util::create_dns_client_config_at(self.clock.time_provider()),
            |_| {},
        );
        tokio::pin!(handshake);
        match select(handshake, relay).await {
            Either::Left((result, _)) => result,
            Either::Right((result, _)) => {
                result?;
                Err(io::ErrorKind::UnexpectedEof.into())
            }
        }
    }
    async fn request(&self, method: Method, sender: &mut Sender) -> io::Result<()> {
        let request = self.build_request(method)?;
        let mut response = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        if !response.status().is_success() {
            return Err(io::Error::other("probe HTTP status"));
        }
        let mut remaining = 262144usize;
        while let Some(frame) = response.body_mut().frame().await {
            if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
                remaining = remaining
                    .checked_sub(data.remaining())
                    .ok_or(io::ErrorKind::InvalidData)?;
            }
        }
        Ok(())
    }
    fn build_request(&self, method: Method) -> io::Result<hyper::Request<Empty<Bytes>>> {
        let path = &self.url[url::Position::BeforePath..url::Position::AfterQuery];
        hyper::Request::builder()
            .method(if method == Method::Head {
                "HEAD"
            } else {
                "GET"
            })
            .uri(if path.is_empty() { "/" } else { path })
            .header(
                "Host",
                &self.url[url::Position::BeforeHost..url::Position::AfterPort],
            )
            .body(Empty::<Bytes>::new())
            .map_err(io::Error::other)
    }
}
fn unsolicited(setup: &crate::tcp::tcp_handler::TcpClientSetupResult) -> bool {
    setup
        .early_data
        .as_ref()
        .is_some_and(|data| !data.is_empty())
}

#[cfg(test)]
mod tests;
