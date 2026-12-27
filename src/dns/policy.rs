//! Order DNS candidates before any network operation. Keep result priority in parallel mode.
use super::IpStrategy;
use crate::address::NetLocation;
use crate::config::dns::{GroupPolicy, ServerPolicy};
use crate::resolver::{DnsExchangeFuture, ResolveFuture, Resolver};
use hickory_resolver::proto::rr::RecordType;
use std::{io, net::SocketAddr, sync::Arc};
use tokio::time::Instant;

mod lookup;
type Handle = Arc<dyn Resolver>;

#[derive(Debug)]
enum Pattern {
    Exact(String),
    Suffix(String),
    Keyword(String),
    Regex(regex::Regex),
}

impl Pattern {
    fn parse(rule: &str) -> io::Result<Self> {
        let rule = rule.trim();
        if let Some(value) = rule.strip_prefix("regexp:") {
            return regex::Regex::new(value)
                .map(Self::Regex)
                .map_err(io::Error::other);
        }
        let (kind, value) = rule.split_once(':').unwrap_or(("keyword", rule));
        let value = value.trim_end_matches('.').to_ascii_lowercase();
        if value.is_empty() {
            return Err(io::Error::other("empty DNS domain matcher"));
        }
        match kind {
            "full" => Ok(Self::Exact(value)),
            "domain" => Ok(Self::Suffix(value)),
            "keyword" => Ok(Self::Keyword(value)),
            _ => Err(io::Error::other(format!(
                "unknown DNS domain matcher: {kind}"
            ))),
        }
    }

    fn matches(&self, name: &str) -> bool {
        match self {
            Self::Exact(value) => value == name,
            Self::Suffix(value) => {
                name == value || name.strip_suffix(value).is_some_and(|s| s.ends_with('.'))
            }
            Self::Keyword(value) => name.contains(value),
            Self::Regex(pattern) => pattern.is_match(name),
        }
    }
}

pub(crate) fn validate_domains(domains: &[String]) -> io::Result<()> {
    for rule in domains {
        Pattern::parse(rule)?;
    }
    Ok(())
}

#[derive(Debug, PartialEq)]
struct Key {
    domains: Vec<String>,
    strategy: IpStrategy,
    skip: bool,
}

#[derive(Debug)]
pub(super) struct Candidate {
    resolver: Handle,
    patterns: Vec<Pattern>,
    key: Key,
    final_query: bool,
}

fn normalized(policy: &ServerPolicy) -> Vec<String> {
    let mut domains: Vec<_> = policy
        .domains
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .collect();
    domains.sort_unstable();
    domains
}

impl Candidate {
    pub(super) fn new(
        resolver: Handle,
        policy: &ServerPolicy,
        strategy: IpStrategy,
    ) -> io::Result<Self> {
        let domains = normalized(policy);
        let patterns = policy
            .domains
            .iter()
            .map(|rule| Pattern::parse(rule))
            .collect::<io::Result<_>>()?;
        Ok(Self {
            resolver,
            patterns,
            key: Key {
                domains,
                strategy,
                skip: policy.skip_fallback,
            },
            final_query: policy.final_query,
        })
    }

    fn accepts(&self, kind: Option<RecordType>) -> bool {
        !matches!(
            (self.key.strategy, kind),
            (IpStrategy::Ipv4Only, Some(RecordType::AAAA))
                | (IpStrategy::Ipv6Only, Some(RecordType::A))
        )
    }

    fn matches(&self, name: &str) -> bool {
        self.patterns.iter().any(|pattern| pattern.matches(name))
    }
}

#[derive(Debug)]
pub(super) struct Pool {
    candidates: Vec<Candidate>,
    policy: GroupPolicy,
}

impl Pool {
    pub(super) fn build(candidates: Vec<Candidate>, policy: GroupPolicy) -> io::Result<Handle> {
        if candidates.is_empty() {
            return Err(io::Error::other("DNS pool has no candidates"));
        }
        Ok(Arc::new(Self { candidates, policy }))
    }

    fn select(&self, name: &str) -> Vec<&Candidate> {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let mut selected = Vec::new();
        let mut fallback = Vec::new();
        for candidate in &self.candidates {
            if candidate.matches(&name) {
                selected.push(candidate);
            } else if !candidate.key.skip {
                fallback.push(candidate);
            }
        }
        self.add_fallback(&mut selected, fallback);
        selected
    }

    fn add_fallback<'a>(&'a self, list: &mut Vec<&'a Candidate>, fallback: Vec<&'a Candidate>) {
        if !(self.policy.disable_fallback
            || self.policy.disable_fallback_if_match && !list.is_empty())
        {
            list.extend(fallback);
        }
        if let Some(last) = list.iter().position(|c| c.final_query) {
            list.truncate(last + 1);
        }
        if list.is_empty() {
            list.push(&self.candidates[0]);
        }
    }

    fn exchange_inner(&self, bytes: Vec<u8>, deadline: Option<Instant>) -> DnsExchangeFuture {
        let Ok(request) = super::message::decode(&bytes) else {
            return Box::pin(async { Err(io::ErrorKind::InvalidInput.into()) });
        };
        let Some(question) = request.queries.first() else {
            return Box::pin(async { Err(io::ErrorKind::InvalidInput.into()) });
        };
        let groups = self.batch(&question.name.to_ascii(), Some(question.query_type));
        if groups.is_empty() {
            return no_family(request);
        }
        self.run(groups, move |r| match deadline {
            Some(limit) => r.exchange_with_deadline(bytes.clone(), limit),
            None => r.exchange(bytes.clone()),
        })
    }
}

fn no_family(request: hickory_resolver::proto::op::Message) -> DnsExchangeFuture {
    use hickory_resolver::proto::op::ResponseCode;
    let answer = super::fake_ip::responder::response(&request, ResponseCode::NoError);
    Box::pin(async move { answer.to_vec().map_err(io::Error::other) })
}

impl Resolver for Pool {
    fn resolve_location(&self, location: &NetLocation) -> ResolveFuture {
        let Some(name) = location.address().hostname() else {
            return self.candidates[0].resolver.resolve_location(location);
        };
        let target = location.clone();
        self.run(self.batch(name, None), move |resolver| {
            resolver.resolve_location(&target)
        })
    }

    fn network_epoch(&self) -> u64 {
        self.candidates[0].resolver.network_epoch()
    }

    fn exchange(&self, bytes: Vec<u8>) -> DnsExchangeFuture {
        self.exchange_inner(bytes, None)
    }

    fn exchange_with_deadline(&self, bytes: Vec<u8>, deadline: Instant) -> DnsExchangeFuture {
        self.exchange_inner(bytes, Some(deadline))
    }
}
