use super::*;
// This helper is also copied into baseline checkouts without crate::atomic.
#[cfg(not(target_has_atomic = "64"))]
use portable_atomic::AtomicU64;
use std::hint::black_box;
#[cfg(target_has_atomic = "64")]
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::time::Instant;

#[derive(Debug)]
struct CountedResolver(AtomicU64);

impl Resolver for CountedResolver {
    fn resolve_location(&self, _: &NetLocation) -> crate::resolver::ResolveFuture {
        self.0.fetch_add(1, Relaxed);
        Box::pin(async { Ok(vec!["203.0.113.7:443".parse().unwrap()]) })
    }
}

fn variable(name: &str, default: usize) -> usize {
    std::env::var(name)
        .map(|v| v.parse().unwrap())
        .unwrap_or(default)
}

fn random(state: &mut u64) -> usize {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state as usize
}

#[test]
#[ignore = "manual release-mode selector comparison"]
fn selector_measurement() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let scenario = Scenario::from_env();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let counted = Arc::new(CountedResolver(AtomicU64::new(0)));
    let resolver: Arc<dyn Resolver> = counted.clone();
    let started = Instant::now();
    let selector = scenario.build(&resolver, &resources);
    let build_ms = started.elapsed().as_secs_f64() * 1000.0;
    let queries = scenario.queries();
    let lookup = |index: usize| {
        let query = &queries[index & (queries.len() - 1)];
        runtime.block_on(query.lookup(&scenario.mode, &selector, &resolver))
    };
    scenario.validate(&queries, &lookup);
    let measurement = measure(&counted, lookup);
    scenario.report(build_ms, measurement);
}

struct Scenario {
    count: usize,
    policies: usize,
    mode: String,
    workload: String,
    guards: String,
}

fn name(i: usize) -> String {
    format!("h{i}.group{}.example", i % 16)
}

impl Scenario {
    fn from_env() -> Self {
        let count = variable("BENCH_COUNT", 100_000);
        let policies = variable("BENCH_POLICIES", 1);
        assert!(count > 0 && policies > 0 && policies <= count);
        Self {
            count,
            policies,
            mode: std::env::var("BENCH_MODE").unwrap_or("ordinary".into()),
            workload: std::env::var("BENCH_WORKLOAD").unwrap_or("mixed".into()),
            guards: std::env::var("BENCH_PORTS").unwrap_or("none".into()),
        }
    }
    fn entry_port(&self, i: usize) -> u16 {
        if self.guards == "mixed" && i.is_multiple_of(2) {
            80
        } else {
            443
        }
    }
    fn mask(&self, i: usize) -> NetLocationMask {
        let mask = if self.guards == "none" {
            name(i)
        } else {
            format!("{}:{}", name(i), self.entry_port(i))
        };
        NetLocationMask::from(&mask).unwrap()
    }
    fn rules(&self) -> Vec<ConnectRule> {
        let mut rules = Vec::new();
        if self.mode == "dns" {
            rules.push(ConnectRule::new(
                vec![NetLocationMask::from("198.18.0.0/15").unwrap()],
                ConnectAction::Block,
            ));
        }
        for policy in 0..self.policies {
            let start = self.count * policy / self.policies;
            let end = self.count * (policy + 1) / self.policies;
            let masks = (start..end).map(|i| self.mask(i)).collect();
            rules.push(ConnectRule::new(masks, ConnectAction::Block));
        }
        rules
    }
    fn cache_size(&self) -> usize {
        if matches!(self.mode.as_str(), "warm" | "cold") {
            10_000
        } else {
            0
        }
    }
    fn build(
        &self,
        resolver: &Arc<dyn Resolver>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> ClientProxySelector {
        let mut rules = self.rules();
        let group =
            crate::tcp::chain_builder::build_direct_chain_group(resolver.clone(), resources);
        rules.push(ConnectRule::new(
            vec![NetLocationMask::ANY],
            ConnectAction::new_allow(None, group),
        ));
        let capacity = self.cache_size();
        let selector =
            ClientProxySelector::with_options_and_cache_size(rules, capacity > 0, capacity);
        assert_eq!(selector.is_cache_enabled(), capacity > 0);
        selector
    }
    fn queries(&self) -> Vec<Query> {
        let mut rng = 0x83ab_d317_26e3_a175;
        let count = if self.mode == "cold" { 32768 } else { 4096 };
        (0..count)
            .map(|index| self.query(index, &mut rng))
            .collect()
    }
    fn query(&self, index: usize, rng: &mut u64) -> Query {
        let id = match self.workload.as_str() {
            "early" => random(rng) % self.count.min(16),
            "late" => self.count - 1 - random(rng) % self.count.min(16),
            _ => random(rng) % self.count,
        };
        let hit = self.workload != "miss" && (self.workload != "mixed" || random(rng) & 1 == 0);
        let host = self.host(index, rng, id, hit);
        let port = if self.guards == "none" || random(rng) & 1 == 0 {
            443
        } else {
            80
        };
        let expected = hit && (self.guards == "none" || port == self.entry_port(id));
        let location = NetLocation::new(Address::Hostname(host.clone()), port);
        Query {
            host,
            location,
            expected,
        }
    }
    fn host(&self, index: usize, rng: &mut u64, id: usize, hit: bool) -> String {
        let mut host = if hit {
            format!("a.{}", name(id))
        } else {
            format!("miss{}.invalid", random(rng))
        };
        if self.mode == "cold" {
            host = format!("q{index}.{host}");
        }
        if random(rng) & 3 == 0 {
            host.make_ascii_uppercase();
            host.push('.');
        }
        host
    }
    fn validate(&self, queries: &[Query], lookup: &impl Fn(usize) -> bool) {
        if self.mode == "cold" {
            let keys: std::collections::HashSet<_> = queries
                .iter()
                .map(|q| RoutingCacheKey::from_location(&q.location))
                .collect();
            assert_eq!(keys.len(), queries.len());
            assert!(queries.len() > self.cache_size());
        }
        if self.mode != "floor" {
            for (i, q) in queries.iter().enumerate() {
                assert_eq!(lookup(i), q.expected, "query {i}");
            }
        }
    }
    fn report(&self, build_ms: f64, measurement: Measurement) {
        let Measurement {
            samples,
            iterations,
            resolver_calls,
        } = measurement;
        let expected = if self.mode == "dns" {
            (15 * iterations) as u64
        } else {
            0
        };
        assert_eq!(resolver_calls, expected);
        println!(
            "SELECTOR_BENCH {}",
            serde_json::json!({
                "count":self.count,"policies":self.policies,"mode":self.mode,"workload":self.workload,"ports":self.guards,
                "build_ms":build_ms,"median_ns":samples[7],"batch_p95_ns":samples[14],
                "iterations":iterations,"samples":samples,"resolver_calls":resolver_calls,
            })
        );
    }
}

struct Query {
    host: String,
    location: NetLocation,
    expected: bool,
}

impl Query {
    async fn lookup(
        &self,
        mode: &str,
        selector: &ClientProxySelector,
        resolver: &Arc<dyn Resolver>,
    ) -> bool {
        if mode == "floor" {
            return black_box(self.location.clone()).port() == 443;
        }
        if mode == "sniff" {
            return self.sniff(selector, resolver).await;
        }
        matches!(
            selector
                .judge(self.location.clone().into(), resolver)
                .await
                .unwrap(),
            ConnectDecision::Block
        )
    }
    async fn sniff(&self, selector: &ClientProxySelector, resolver: &Arc<dyn Resolver>) -> bool {
        let literal =
            NetLocation::from_ip_addr("203.0.113.7".parse().unwrap(), self.location.port());
        let IngressTarget::Forward(target) = selector.prepare(literal.into()).unwrap() else {
            panic!()
        };
        let result = selector
            .judge_prepared(target, Some(&self.host), resolver)
            .await
            .unwrap();
        matches!(result.decision, ConnectDecision::Block)
    }
}

struct Measurement {
    samples: Vec<f64>,
    iterations: usize,
    resolver_calls: u64,
}
fn timed_batches(lookup: impl Fn(usize) -> bool) -> impl FnMut(usize) -> f64 {
    let mut cursor = 0usize;
    move |n: usize| {
        let start = Instant::now();
        for _ in 0..n {
            black_box(lookup(black_box(cursor)));
            cursor = cursor.wrapping_add(1);
        }
        start.elapsed().as_secs_f64() * 1e9 / n as f64
    }
}
fn measure(counted: &CountedResolver, lookup: impl Fn(usize) -> bool) -> Measurement {
    let mut run = timed_batches(lookup);
    let calibration = run(32).max(1.0);
    let iterations = (5_000_000.0 / calibration).clamp(4.0, 262_144.0) as usize;
    run(iterations);
    counted.0.store(0, Relaxed);
    let mut samples: Vec<_> = (0..15).map(|_| run(iterations)).collect();
    samples.sort_by(f64::total_cmp);
    let resolver_calls = counted.0.load(Relaxed);
    Measurement {
        samples,
        iterations,
        resolver_calls,
    }
}
