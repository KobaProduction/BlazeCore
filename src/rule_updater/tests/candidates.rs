use super::*;
#[derive(Debug)]
struct Bootstrap;
impl crate::resolver::Resolver for Bootstrap {
    fn resolve_location(
        &self,
        location: &crate::address::NetLocation,
    ) -> crate::resolver::ResolveFuture {
        assert_eq!(location.address().to_string(), "remote.invalid");
        Box::pin(async {
            Ok(vec![
                "192.0.2.1:8080".parse().unwrap(),
                "192.0.2.2:8080".parse().unwrap(),
            ])
        })
    }
}
async fn socks(listener: &TcpListener, ip: u8) -> TcpStream {
    let (mut stream, _) = listener.accept().await.unwrap();
    let connect = socks_connect(&mut stream).await;
    assert_eq!(connect, [5, 1, 0, 1, 192, 0, 2, ip, 31, 144]);
    stream
}
pub(super) async fn stalled() {
    let resources = new_scope(GlobalLimits::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dir = directory();
    let source = proxy_source(dir.path(), &listener);
    let mut dns = DnsRegistry::new(&resources);
    dns.register("bootstrap".into(), Arc::new(Bootstrap));
    let fixture = tokio::spawn(serve_socks(listener));
    let transfer = Transfer::new(&dns, GlobalLimits::default());
    drop(
        timeout(Duration::from_secs(2), fetch(&source, &transfer))
            .await
            .unwrap()
            .unwrap(),
    );
    timeout(Duration::from_secs(2), fixture)
        .await
        .unwrap()
        .unwrap();
}
fn proxy_source(dir: &Path, listener: &TcpListener) -> RuleSource {
    let mut source = source("http://remote.invalid:8080/rules", &dir.join("rules.json"));
    let download = source.download.as_mut().unwrap();
    download.bootstrap_url = "bootstrap".into();
    download.client_chain = serde_json::from_value(serde_json::json!({
        "address": listener.local_addr().unwrap().to_string(), "protocol": {"type": "socks"}
    }))
    .unwrap();
    source
}
async fn serve_socks(listener: TcpListener) {
    let mut stalled = socks(&listener, 1).await;
    let mut working = socks(&listener, 2).await;
    working
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
        .await
        .unwrap();
    assert!(
        request(&mut working)
            .await
            .contains("host: remote.invalid:8080")
    );
    working.write_all(&response(200, "", VALID)).await.unwrap();
    assert!(stalled.read_u8().await.is_err());
}
pub(super) fn aliases() {
    let dir = directory();
    let path = dir.path().join("cache.json");
    let source = source("https://example.invalid/rules.json", &path);
    check_aliases(dir.path(), &source);
    let cycle = dir.path().join("cycle.json");
    symlink("./cycle.json", &cycle).unwrap();
    assert!(
        crate::rule_set::source_identity(&cycle)
            .unwrap_err()
            .to_string()
            .contains("loop")
    );
}
fn check_aliases(dir: &Path, source: &RuleSource) {
    for suffix in [".blazecore-update.lock", ".blazecore-update.tmp"] {
        let alias = dir.join(format!("alias{suffix}.json"));
        symlink(format!("cache.json{suffix}"), &alias).unwrap();
        let mut config = configs(source);
        config.push(
            serde_json::from_value(
                serde_json::json!({"rule_source_group": "alias", "rules": [{"path": alias}]}),
            )
            .unwrap(),
        );
        let error = crate::rule_set::validate_remote_paths(&mut config, &[]).unwrap_err();
        assert!(
            error.to_string().contains("overlaps rule_cache_dir"),
            "{error}"
        );
    }
}
pub(super) async fn ipv6() {
    let resources = new_scope(GlobalLimits::default());
    let listener = TcpListener::bind("[::1]:0").await.unwrap();
    let url = format!("http://{}/rules", listener.local_addr().unwrap());
    let fixture = tokio::spawn(async move {
        let (mut stream, _) = timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        request(&mut stream).await;
        stream.write_all(&response(200, "", VALID)).await.unwrap();
    });
    let dir = directory();
    let path = dir.path().join("rules.json");
    let outcome = update(&source(&url, &path), Limits::default(), &resources)
        .await
        .unwrap();
    assert_eq!(outcome, Outcome::Updated);
    fixture.await.unwrap();
}
