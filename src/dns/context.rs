use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use hickory_resolver::proto::op::{Message, MessageType, ResponseCode};
use hickory_resolver::proto::rr::RecordType;

use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::resolver::Resolver;

use super::fake_ip::responder::{precheck, response};
use super::fake_ip::{DnsDecision, FakeDnsResponder, FakeIpOptions, FakeIpPool};
use super::message::UDP_PAYLOAD_LIMIT;

const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) fn deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + EXCHANGE_TIMEOUT
}

type RouteLookup = dyn Fn(&str) -> super::DnsRoute + Send + Sync;

#[derive(Clone)]
struct Routing(Arc<RouteLookup>);

impl std::fmt::Debug for Routing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Routing")
    }
}

#[derive(Debug, Clone)]
pub struct DnsContext {
    routing: Option<Routing>,
    forward_bindings: bool,
    responder: Option<Arc<FakeDnsResponder>>,
    hosts: Arc<super::StaticHosts>,
    real: Arc<dyn Resolver>,
}

impl DnsContext {
    pub fn real(real: Arc<dyn Resolver>) -> Self {
        Self {
            responder: None,
            forward_bindings: false,
            routing: None,
            hosts: Arc::default(),
            real,
        }
    }

    #[cfg(test)]
    pub fn new(options: FakeIpOptions, real: Arc<dyn Resolver>) -> io::Result<Self> {
        options.validate()?;
        let pool = Arc::new(FakeIpPool::new(&options)?);
        Self::with_pool(options, real, pool)
    }

    pub(crate) fn with_pool(
        options: FakeIpOptions,
        real: Arc<dyn Resolver>,
        pool: Arc<FakeIpPool>,
    ) -> io::Result<Self> {
        Ok(Self {
            forward_bindings: options.https_records == super::fake_ip::HttpsRecords::Forward,
            responder: Some(Arc::new(FakeDnsResponder::new(options, pool)?)),
            routing: None,
            hosts: Arc::default(),
            real,
        })
    }

    pub(super) fn with_hosts(mut self, hosts: Arc<super::StaticHosts>) -> Self {
        self.hosts = hosts;
        self
    }

    pub(super) fn with_resolver(&self, real: Arc<dyn Resolver>) -> Self {
        Self {
            real,
            ..self.clone()
        }
    }

    pub(crate) fn with_routing(
        &self,
        route: impl Fn(&str) -> super::DnsRoute + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            routing: Some(Routing(Arc::new(route))),
            ..self.clone()
        })
    }

    pub fn restore(&self, address: IpAddr) -> io::Result<Option<String>> {
        self.responder
            .as_ref()
            .map_or(Ok(None), |responder| responder.pool.restore(address))
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        self.responder
            .as_ref()
            .is_some_and(|responder| responder.pool.contains(address))
    }

    #[cfg(test)]
    pub fn allocate(&self, name: &str, ipv6: bool) -> io::Result<IpAddr> {
        self.responder.as_ref().unwrap().pool.allocate(name, ipv6)
    }

    pub fn tcp_stream(self: &Arc<Self>) -> Box<dyn AsyncStream> {
        Box::new(super::stream::TcpDnsStream::new(self.clone()))
    }

    pub fn udp_stream(self: &Arc<Self>) -> Box<dyn AsyncMessageStream> {
        Box::new(super::stream::UdpDnsStream::new(self.clone()))
    }

    pub async fn exchange(&self, bytes: Vec<u8>, tcp: bool) -> io::Result<Option<Vec<u8>>> {
        let request = match crate::dns::message::decode(&bytes) {
            Ok(request) => request,
            Err(_) => return Ok(None),
        };
        let decision = self.decide(&request).await;
        let answer = match decision {
            DnsDecision::Drop => return Ok(None),
            DnsDecision::Answer(answer) => answer,
            DnsDecision::Forward => self.forward(&request, bytes).await,
        };
        encode(&request, &answer, tcp).map(Some)
    }

    fn route(&self, request: &Message) -> Option<super::DnsRoute> {
        let policy = self.routing.as_ref()?;
        let name = request.queries.first()?.name.to_ascii();
        Some((policy.0)(&name.trim_end_matches('.').to_ascii_lowercase()))
    }

    async fn decide(&self, request: &Message) -> DnsDecision {
        if let Some(decision) = precheck(request) {
            return decision;
        }
        if self.route(request) == Some(super::DnsRoute::Block) {
            return DnsDecision::Answer(response(request, ResponseCode::Refused));
        }
        if let Some(decision) = self.hosts.decide(request) {
            return decision;
        }
        let Some(responder) = &self.responder else {
            return DnsDecision::Forward;
        };
        if responder.pool.persistent() && is_ip(request) {
            return persistent_decision(responder.clone(), request).await;
        }
        responder.decide(request)
    }

    fn allow_forward(&self, request: &Message) -> bool {
        if self.routing.is_none() || is_ip(request) {
            return true;
        }
        self.forward_bindings
            && matches!(
                request.queries[0].query_type,
                RecordType::HTTPS | RecordType::SVCB
            )
    }

    async fn forward(&self, request: &Message, bytes: Vec<u8>) -> Message {
        if !self.allow_forward(request) {
            return response(request, ResponseCode::NoError);
        }
        let real = match self.route(request) {
            None => self.real.clone(),
            Some(route) => super::resolver_for(&self.real, route),
        };
        match real.exchange_with_deadline(bytes, deadline()).await {
            Ok(reply) => self
                .check_response(request, &reply)
                .unwrap_or_else(|_| response(request, ResponseCode::ServFail)),
            Err(err) if err.kind() == io::ErrorKind::Unsupported => {
                response(request, ResponseCode::Refused)
            }
            Err(_) => response(request, ResponseCode::ServFail),
        }
    }

    fn check_response(&self, request: &Message, bytes: &[u8]) -> io::Result<Message> {
        let response = crate::dns::message::decode(bytes)?;
        if response.metadata.message_type != MessageType::Response
            || response.metadata.id != request.metadata.id
            || response.metadata.op_code != request.metadata.op_code
            || response.queries != request.queries
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unassociated DNS response",
            ));
        }
        if crate::dns::message::addresses(&response).any(|ip| self.contains(ip)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "real DNS returned a synthetic address",
            ));
        }
        Ok(response)
    }
}

fn is_ip(request: &Message) -> bool {
    matches!(
        request.queries[0].query_type,
        RecordType::A | RecordType::AAAA
    )
}

async fn persistent_decision(responder: Arc<FakeDnsResponder>, request: &Message) -> DnsDecision {
    let decision = allocate(responder, request.clone());
    match tokio::time::timeout(EXCHANGE_TIMEOUT, decision).await {
        Ok(Ok(decision)) => decision,
        _ => DnsDecision::Answer(response(request, ResponseCode::ServFail)),
    }
}

async fn allocate(responder: Arc<FakeDnsResponder>, request: Message) -> io::Result<DnsDecision> {
    let permit = responder
        .pool
        .persistence_admission
        .clone()
        .acquire_owned()
        .await
        .map_err(io::Error::other)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        responder.decide(&request)
    })
    .await
    .map_err(io::Error::other)
}

fn encode(request: &Message, answer: &Message, tcp: bool) -> io::Result<Vec<u8>> {
    let encoded = answer.to_vec().map_err(io::Error::other)?;
    let limit = request.max_payload().min(UDP_PAYLOAD_LIMIT);
    if !tcp && encoded.len() > usize::from(limit) {
        return truncate(answer, limit);
    }
    if encoded.len() > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response exceeds TCP frame size",
        ));
    }
    Ok(encoded)
}

fn truncate(answer: &Message, limit: u16) -> io::Result<Vec<u8>> {
    let mut truncated = answer.truncate();
    truncated.metadata.authentic_data = false;
    if let Some(edns) = &mut truncated.edns {
        *edns.options_mut() = Default::default();
        edns.set_max_payload(limit);
    }
    let mut encoded = truncated.to_vec().map_err(io::Error::other)?;
    if encoded.len() > usize::from(limit) {
        truncated.queries.clear();
        encoded = truncated.to_vec().map_err(io::Error::other)?;
    }
    if encoded.len() > usize::from(limit) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS reply exceeds UDP limit",
        ));
    }
    Ok(encoded)
}

#[derive(Debug)]
pub struct FakeDnsResolver {
    real: Arc<dyn Resolver>,
    context: Arc<DnsContext>,
}

impl FakeDnsResolver {
    pub fn new(real: Arc<dyn Resolver>, context: Arc<DnsContext>) -> Self {
        Self { real, context }
    }
}

impl Resolver for FakeDnsResolver {
    fn network_epoch(&self) -> u64 {
        self.real.network_epoch()
    }

    fn resolve_location(
        &self,
        location: &crate::address::NetLocation,
    ) -> crate::resolver::ResolveFuture {
        let future = self.real.resolve_location(location);
        let context = self.context.clone();
        Box::pin(async move {
            let mut addresses = future.await?;
            addresses.retain(|address| !context.contains(address.ip()));
            if addresses.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "real DNS returned no usable addresses (possible Fake DNS loop)",
                ));
            }
            Ok(addresses)
        })
    }

    fn fake_dns_context(&self) -> Option<Arc<DnsContext>> {
        Some(self.context.clone())
    }

    fn exchange(&self, request: Vec<u8>) -> crate::resolver::DnsExchangeFuture {
        self.real.exchange(request)
    }

    fn exchange_with_deadline(
        &self,
        request: Vec<u8>,
        deadline: tokio::time::Instant,
    ) -> crate::resolver::DnsExchangeFuture {
        self.real.exchange_with_deadline(request, deadline)
    }
}
