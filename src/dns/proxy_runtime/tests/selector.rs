use super::*;
const CONFIG: &str = r#"[
  {
    "client_group": "dns-route",
    "type": "selector",
    "default": "usable",
    "client_chains": [
      {
        "chain": [
          {
            "name": "unavailable",
            "bind_interface": "blazecore-missing",
            "protocol": {
              "type": "direct"
            }
          }
        ]
      },
      {
        "chain": [
          {
            "name": "usable",
            "protocol": {
              "type": "direct"
            }
          }
        ]
      }
    ]
  },
  {
    "dns_group": "upstream",
    "dns_servers": [
      {
        "url": "udp://192.0.2.1",
        "client_chain": "dns-route"
      }
    ]
  }
]"#;
pub(super) async fn change() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let mut validated = crate::config::compile_configs(serde_json::from_str(CONFIG).unwrap())
        .await
        .unwrap();
    let mut owner = crate::control::selection::SelectionOwner::new(None).unwrap();
    owner
        .activate(validated.catalog.take().unwrap().selection)
        .unwrap();
    let provider = provider(validated, &resources);
    exercise(&provider, &mut owner).await;
}
fn provider(
    mut validated: crate::config::ValidatedConfigs,
    resources: &Arc<ResourceScope>,
) -> ProxyRuntimeProvider {
    let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
    let chains = validated.dns_groups.remove(0).specs.remove(0).client_chains;
    let group = crate::tcp::chain_builder::try_build_client_chain_group(
        crate::option_util::NoneOrSome::Some(chains),
        resolver.clone(),
        resources,
    )
    .unwrap();
    ProxyRuntimeProvider::with_bootstrap(Arc::new(group), resolver, TEST_CONNECT_TIMEOUT, resources)
        .with_quic_memory(0)
}
async fn exercise(
    provider: &ProxyRuntimeProvider,
    owner: &mut crate::control::selection::SelectionOwner,
) {
    let local = "0.0.0.0:0".parse().unwrap();
    let server = "192.0.2.1:53".parse().unwrap();
    let udp = provider.bind_udp(local, server).await.unwrap();
    let bind = || provider.quic_binder().unwrap().bind_quic(local, server);
    let quic = bind().unwrap();
    owner.select("dns-route", "unavailable").unwrap();
    assert!(provider.bind_udp(local, server).await.is_err());
    assert!(bind().is_err());
    assert!(udp.local_addr().is_ok());
    assert!(quic.local_addr().is_ok());
    owner.select("dns-route", "usable").unwrap();
    assert!(provider.bind_udp(local, server).await.is_ok());
    assert!(bind().is_ok());
}
