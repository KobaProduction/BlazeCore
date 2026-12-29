use super::*;

use tokio::net::TcpListener;
fn declared_catalog(address: String) -> Catalog {
    let configs = serde_json::from_value(json!([
        {"client_group":"path","client_chains":[{"name":"declared","chain":[
            {"address":address,"protocol":{"type":"http"}},
            {"address":"exit.invalid:80","protocol":{"type":"http"}}
        ]}]},
        {"client_group":"auto","type":"url-test","url":"http://192.0.2.1/",
         "timeout":1000,"client_chains":["path"]},
        {"client_group":"other","type":"url-test","url":"http://192.0.2.1/",
         "timeout":2000,"expected_status":"500-503","client_chains":["path"]},
        {"client_group":"route","client_chains":[{"chain":[
            {"address":"caller.invalid:80","protocol":{"type":"http"}},"auto",
            {"address":"suffix.invalid:80","protocol":{"type":"http"}}
        ]}]}
    ]))
    .unwrap();
    crate::config::create_server_configs(configs)
        .unwrap()
        .catalog
        .unwrap()
}
pub(super) async fn declared() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let address = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let catalog = declared_catalog(address);
        let caller_resolver = Arc::new(PendingAnswers::default());
        let resources = crate::resources::test_support::new_scope(Default::default());
        let _caller = crate::tcp::chain_builder::try_build_client_proxy_chain(
            catalog.route("route").unwrap().hops,
            caller_resolver.clone(),
            &resources,
        )
        .unwrap();
        exercise(catalog, &resources, listener).await;
        let calls = caller_resolver.0.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(calls, 0);
    })
    .await
    .unwrap();
}
async fn exercise(
    catalog: Catalog,
    resources: &Arc<crate::resources::ResourceScope>,
    listener: TcpListener,
) {
    let generation = Arc::new(generation_with_resources(
        catalog,
        Arc::new(crate::resolver::NativeResolver::new()),
        resources,
    ));
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    publish_for_api_probes(&service.runtime, &generation).await;
    let group = &generation.catalog.selection.automatic.0["auto"];
    let round = automatic_round_fixture(group);
    let epoch = service.runtime.probe_epoch();
    let serve = serve(&listener);
    tokio::join!(
        serve,
        run_automatic_round(round, &service.runtime, &generation, &epoch)
    );
    check_health(&generation);
    service.shutdown().await;
}

#[tokio::test]
async fn shared_target_keeps_automatic_and_manual_status_policies_separate() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let catalog = declared_catalog(listener.local_addr().unwrap().to_string());
        let generation = Arc::new(generation(catalog, Arc::new(Answers(Vec::new()))));
        let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
        publish_for_api_probes(&service.runtime, &generation).await;
        check_status(&service.runtime, &generation, &listener).await;
        let groups = &generation.catalog.selection.automatic.0;
        assert!(groups["auto"].history("path")[0]["delay"].as_u64().unwrap() > 0);
        let rejected = groups["other"].history("path");
        assert_eq!(rejected.as_array().unwrap().len(), 2);
        assert!(rejected.as_array().unwrap().iter().all(|v| v["delay"] == 0));
        service.shutdown().await;
    })
    .await
    .unwrap();
}

async fn check_status(runtime: &ControlRuntime, generation: &Generation, listener: &TcpListener) {
    let groups = &generation.catalog.selection.automatic.0;
    let round = automatic_round_fixture(&groups["other"]);
    let epoch = runtime.probe_epoch();
    tokio::join!(
        serve(listener),
        run_automatic_round(round, runtime, generation, &epoch)
    );
    assert_eq!(groups["other"].health("path"), "dead");
    assert_eq!(groups["auto"].health("path"), "unprobed");
    check_manual_status(runtime, generation, listener).await;
}

async fn check_manual_status(
    runtime: &ControlRuntime,
    generation: &Generation,
    listener: &TcpListener,
) {
    let groups = &generation.catalog.selection.automatic.0;
    let mut query = query();
    query.url = url::Url::parse("http://192.0.2.1/").unwrap();
    query.expected = vec![(204, 204)];
    let (_, filtered) = tokio::join!(serve(listener), probe(runtime, generation, "path", &query));
    assert!(filtered.is_ok());
    assert_eq!(groups["auto"].health("path"), "unprobed");
    query.expected.clear();
    let (_, result) = tokio::join!(serve(listener), probe(runtime, generation, "path", &query));
    assert!(result.is_ok());
    assert_eq!(groups["auto"].health("path"), "healthy");
    assert_eq!(groups["other"].health("path"), "dead");
}

fn check_health(generation: &Generation) {
    let group = &generation.catalog.selection.automatic.0["auto"];
    assert_eq!(group.health("path"), "healthy");
    assert_eq!(
        generation.catalog.selection.automatic.0["other"].health("path"),
        "unprobed"
    );
}
async fn serve(listener: &TcpListener) {
    let (mut stream, _) = listener.accept().await.unwrap();
    for target in ["exit.invalid:80", "192.0.2.1:80"] {
        let header = read(&mut stream).await;
        assert!(header.starts_with(format!("CONNECT {target} HTTP/1.1").as_bytes()));
        stream
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .unwrap();
    }
    let header = read(&mut stream).await;
    assert!(header.starts_with(b"HEAD / HTTP/1.1"));
    stream
        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
}
async fn read(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") {
        header.push(stream.read_u8().await.unwrap());
    }
    header
}
pub(super) async fn rejected() {
    let mut catalog = catalog();
    catalog.nodes.insert("REJECT".into(), CatalogNode::Reject);
    let generation = Arc::new(generation(catalog, Arc::new(Answers(Vec::new()))));
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    publish_for_api_probes(&service.runtime, &generation).await;
    let before = crate::clash_api::dto::proxy(&generation, &Default::default(), "REJECT").unwrap();
    let error = probe(&service.runtime, &generation, "REJECT", &query())
        .await
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    let after = crate::clash_api::dto::proxy(&generation, &Default::default(), "REJECT").unwrap();
    assert_eq!(after, before);
    let history = generation
        .probes
        .url_history("REJECT", "http://probe.invalid/");
    assert_eq!(history, json!([]));
    service.shutdown().await;
}
pub(super) async fn fence() {
    let generation = Arc::new(generation(catalog(), Arc::new(Answers(Vec::new()))));
    let mut service = crate::control::runtime::ControlService::new(Default::default()).unwrap();
    let runtime = &service.runtime;
    publish_for_api_probes(runtime, &generation).await;
    let epoch = runtime.probe_epoch();
    assert_eq!(
        with_probe_epoch(runtime, &generation, &epoch, || 7).unwrap(),
        7
    );

    epoch.cancel();
    check_fence(runtime, &generation, &epoch);
    service.shutdown().await;
}
fn check_fence(runtime: &ControlRuntime, generation: &Generation, epoch: &CancellationToken) {
    let error = with_probe_epoch(runtime, generation, epoch, || {
        panic!("cancelled epoch must not write")
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(error.to_string(), "probe generation changed");

    runtime
        .activating
        .store(true, std::sync::atomic::Ordering::Release);
    let error = with_probe_epoch(runtime, generation, epoch, || {
        panic!("inactive generation must not write")
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    assert_eq!(error.to_string(), "probe generation is no longer active");
}
pub(super) fn authentication() {
    assert!(local_failure(&io::Error::new(
        io::ErrorKind::PermissionDenied,
        ProbePolicyDenied,
    )));
    assert!(!local_failure(&io::Error::new(
        io::ErrorKind::PermissionDenied,
        rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
    )));
    assert!(!local_failure(&io::Error::new(
        io::ErrorKind::PermissionDenied,
        "remote authentication failed",
    )));
    assert!(!local_failure(&io::Error::new(
        io::ErrorKind::InvalidInput,
        "SOCKS server rejected auth method",
    )));
    #[cfg(unix)]
    system_errors();
}
#[cfg(unix)]
fn system_errors() {
    for code in [
        libc::EMFILE,
        libc::ENFILE,
        libc::ENOBUFS,
        libc::ENOMEM,
        libc::EACCES,
    ] {
        assert!(local_failure(&io::Error::from_raw_os_error(code)));
    }
}
