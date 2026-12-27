use super::*;
pub(super) fn automatic_generation(
    id: u64,
    count: usize,
    resolver: Arc<dyn Resolver>,
) -> Arc<Generation> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    automatic_generation_with_resources(id, count, resolver, &resources)
}

pub(super) fn automatic_generation_with_resources(
    id: u64,
    count: usize,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<crate::resources::ResourceScope>,
) -> Arc<Generation> {
    let members: Vec<_> = (0..count)
        .map(|index| json!({"chain":[{"name":format!("member-{index}"), "protocol":{"type":"direct"}}]}))
        .collect();
    let configs = serde_json::from_value(json!([
        {"client_group":"auto", "type":"url-test", "url":"http://probe.invalid/", "interval":10,
            "timeout":1000, "lazy":false, "client_chains":members}
    ]))
    .unwrap();
    let validated = crate::config::create_server_configs(configs).unwrap();
    assert!(validated.control.listeners.is_empty());
    let mut generation = generation_with_resources(validated.catalog.unwrap(), resolver, resources);
    generation.id = id;
    Arc::new(generation)
}

#[derive(Debug, Default)]
pub(super) struct ScheduledAnswers {
    pub(super) calls: Mutex<Vec<String>>,
    pub(super) delays: HashMap<String, Duration>,
    pub(super) local_failures: std::collections::HashSet<String>,
}

impl Resolver for ScheduledAnswers {
    fn resolve_location(&self, location: &NetLocation) -> crate::resolver::ResolveFuture {
        let host = location.address().hostname().unwrap().to_owned();
        self.calls.lock().push(host.clone());
        let delay = self.delays.get(&host).copied();
        let local_failure = self.local_failures.contains(&host);
        Box::pin(async move {
            if local_failure {
                return Err(io::Error::other(ProbePolicyDenied));
            }
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
                Err(io::ErrorKind::ConnectionRefused.into())
            } else {
                std::future::pending().await
            }
        })
    }
}

type ScheduledGroup<'a> = (&'a str, usize, u64, u64);

pub(super) fn scheduled_generation(
    groups: &[ScheduledGroup<'_>],
    resolver: Arc<ScheduledAnswers>,
) -> Arc<Generation> {
    let configs: Vec<_> = groups
        .iter()
        .map(|&(name, count, interval, timeout)| {
            let members = members(name, count);
            json!({
                "client_group": name, "type": "url-test", "url": "http://probe.invalid/",
                "interval": interval, "timeout": timeout, "lazy": false,
                "client_chains": members
            })
        })
        .collect();
    let catalog =
        crate::config::create_server_configs(serde_json::from_value(json!(configs)).unwrap())
            .unwrap()
            .catalog
            .unwrap();
    Arc::new(generation(catalog, resolver))
}

pub(super) async fn advance_rounds(seconds: u64) {
    for _ in 0..seconds * 10 {
        tokio::time::advance(Duration::from_millis(100)).await;
        tokio::task::yield_now().await;
    }
}
pub(super) fn members(name: &str, count: usize) -> Vec<Value> {
    (0..count)
        .map(|index| {
            json!({
                "chain": [{
                    "name": format!("{name}-{index}"),
                    "address": format!("{name}-{index}.invalid:80"),
                    "protocol": {"type": "http"}
                }]
            })
        })
        .collect()
}
