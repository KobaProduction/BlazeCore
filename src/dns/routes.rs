//! Bind resolver roles once per inbound without capturing a reference to the registry.
use super::DnsContext;
use crate::address::NetLocation;
use crate::config::dns::DnsRole;
use crate::resolver::{DnsExchangeFuture, ResolveFuture, Resolver};
use hickory_resolver::proto::{
    op::{Message, MessageType, Query, ResponseCode},
    rr::{Name, RData, RecordType},
};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::time::Instant;

type Handle = Arc<dyn Resolver>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsRoute {
    Direct,
    Proxy,
    Unknown,
    Block,
}

pub(crate) fn resolver_for(resolver: &Handle, route: DnsRoute) -> Handle {
    if route == DnsRoute::Block {
        return Arc::new(Blocked);
    }
    resolver
        .route_resolver(route)
        .unwrap_or_else(|| resolver.clone())
}

#[derive(Debug)]
struct Blocked;

impl Resolver for Blocked {
    fn resolve_location(&self, _: &NetLocation) -> ResolveFuture {
        Box::pin(async { Err(io::ErrorKind::PermissionDenied.into()) })
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct Roles {
    direct: Option<Handle>,
    proxy: Option<Handle>,
    routing: Option<Handle>,
    pub(super) bootstrap: Option<Handle>,
}

impl Roles {
    pub(super) fn set(&mut self, role: DnsRole, resolver: Handle) {
        let slot = match role {
            DnsRole::Direct => &mut self.direct,
            DnsRole::Proxy => &mut self.proxy,
            DnsRole::Routing => &mut self.routing,
            DnsRole::ProxyBootstrap => &mut self.bootstrap,
        };
        *slot = Some(resolver);
    }

    pub(super) fn bind(&self, primary: Handle, fallback: Handle) -> Handle {
        let bootstrap = self.bootstrap.clone().unwrap_or(fallback);
        Arc::new(Binding {
            primary,
            roles: self.clone(),
            bootstrap,
        })
    }
}

#[derive(Debug)]
struct Binding {
    primary: Handle,
    roles: Roles,
    bootstrap: Handle,
}

impl Resolver for Binding {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        self.primary.resolve_location(location)
    }

    fn network_epoch(&self) -> u64 {
        self.primary.network_epoch()
    }

    fn resolve_family(&self, location: &NetLocation, ipv6: bool) -> ResolveFuture {
        let Some(name) = location.address().hostname() else {
            return self.primary.resolve_family(location, ipv6);
        };
        let request = query(name, ipv6);
        let port = location.port();
        let primary = self.primary.clone();
        Box::pin(async move {
            let request = request?;
            let wire = request.to_vec().map_err(io::Error::other)?;
            let response = primary
                .exchange_with_deadline(wire, super::context::deadline())
                .await?;
            family_addresses(&request, &response, port)
        })
    }

    fn fake_dns_context(&self) -> Option<Arc<DnsContext>> {
        let context = self.primary.fake_dns_context()?;
        let resolver = self
            .roles
            .bind(self.primary.clone(), self.bootstrap.clone());
        Some(Arc::new(context.with_resolver(resolver)))
    }

    fn proxy_bootstrap(&self) -> Option<Handle> {
        Some(self.bootstrap.clone())
    }

    fn route_resolver(&self, route: DnsRoute) -> Option<Handle> {
        let selected = match route {
            DnsRoute::Direct => self.roles.direct.as_ref(),
            DnsRoute::Proxy => self.roles.proxy.as_ref(),
            DnsRoute::Unknown => self.roles.routing.as_ref(),
            DnsRoute::Block => return Some(Arc::new(Blocked)),
        }?;
        Some(self.roles.bind(selected.clone(), self.bootstrap.clone()))
    }

    fn exchange(&self, request: Vec<u8>) -> DnsExchangeFuture {
        self.primary.exchange(request)
    }

    fn exchange_with_deadline(&self, request: Vec<u8>, deadline: Instant) -> DnsExchangeFuture {
        self.primary.exchange_with_deadline(request, deadline)
    }
}

fn query(name: &str, ipv6: bool) -> io::Result<Message> {
    // The echoed wire question always has an absolute name.
    let absolute = format!("{}.", name.trim_end_matches('.'));
    let name = Name::from_ascii(absolute).map_err(io::Error::other)?;
    let kind = if ipv6 {
        RecordType::AAAA
    } else {
        RecordType::A
    };
    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name, kind));
    Ok(message)
}

// Follow only aliases of the original question. Limit work on malicious chains and cycles.
fn canonical_name(message: &Message) -> Option<&Name> {
    let query = message.queries.first()?;
    let mut owner = &query.name;
    for _ in 0..=16 {
        let alias = message.answers.iter().find_map(|record| {
            if record.name != *owner || record.dns_class != query.query_class {
                return None;
            }
            match &record.data {
                RData::CNAME(name) => Some(&name.0),
                _ => None,
            }
        });
        let Some(next) = alias else {
            return Some(owner);
        };
        owner = next;
    }
    None
}

pub(super) fn usable_answer(message: &Message) -> bool {
    let Some(question) = message.queries.first() else {
        return false;
    };
    if matches!(question.query_type, RecordType::A | RecordType::AAAA) {
        return answer_ips(message).next().is_some();
    }
    let Some(owner) = canonical_name(message) else {
        return false;
    };
    message.answers.iter().any(|record| {
        &record.name == owner
            && record.dns_class == question.query_class
            && record.record_type() == question.query_type
    })
}

fn answer_ips(message: &Message) -> impl Iterator<Item = IpAddr> + '_ {
    let owner = canonical_name(message);
    message.answers.iter().filter_map(move |record| {
        let question = message.queries.first()?;
        if &record.name != owner? || record.dns_class != question.query_class {
            return None;
        }
        let ip: IpAddr = match (question.query_type, &record.data) {
            (RecordType::A, RData::A(ip)) => ip.0.into(),
            (RecordType::AAAA, RData::AAAA(ip)) => ip.0.into(),
            _ => return None,
        };
        (!ip.is_unspecified()).then_some(ip)
    })
}

fn family_addresses(request: &Message, bytes: &[u8], port: u16) -> io::Result<Vec<SocketAddr>> {
    let answer = super::message::decode(bytes)?;
    check_answer(request, &answer)?;
    let addresses: Vec<_> = answer_ips(&answer)
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    if addresses.is_empty() {
        return Err(io::ErrorKind::NotFound.into());
    }
    Ok(addresses)
}

fn check_answer(request: &Message, answer: &Message) -> io::Result<()> {
    let header = &answer.metadata;
    if header.message_type != MessageType::Response
        || header.id != request.metadata.id
        || header.op_code != request.metadata.op_code
        || request.queries != answer.queries
        || header.truncation
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    match header.response_code {
        ResponseCode::NoError => Ok(()),
        ResponseCode::NXDomain => Err(io::ErrorKind::NotFound.into()),
        code => Err(io::Error::other(format!("DNS response: {code}"))),
    }
}
