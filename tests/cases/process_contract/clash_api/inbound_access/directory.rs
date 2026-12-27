use super::*;

#[cfg(target_os = "linux")]
pub(super) async fn credentials() {
    let mut fixture = Fixture::new();
    let (tcp, _, _echo) = echoes().await;
    let mut core = start_trace(&mut fixture);
    let mut log = read_trace(&mut core).await;

    let args = std::fs::read(format!("/proc/{}/cmdline", core.child.id())).unwrap();
    let password = "fixture-secret-admitted-xG7pq";
    let rejected = "fixture!secret-rejected-Ja2vr";
    let (error, receipt) = submit_credentials(&fixture, password, rejected).await;
    let snapshot = probe_credentials(&fixture, tcp, password, rejected).await;
    stop_trace(&mut core, &mut log).await;
    let responses = json!([error, receipt, snapshot]).to_string();
    check_secrets(password, rejected, log, args, responses);
}

#[cfg(target_os = "linux")]
fn start_trace(fixture: &mut Fixture) -> Process {
    use std::process::{Command, Stdio};
    drop(fixture.reservations.take());
    let child = Command::new(env!("CARGO_BIN_EXE_blazecore"))
        .args(["-t", "1", "--no-reload"])
        .arg(&fixture.config)
        .env("RUST_LOG", "trace")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    Process::from_child(child)
}

#[cfg(target_os = "linux")]
async fn read_trace(core: &mut Process) -> String {
    let mut log = String::new();
    timeout(Duration::from_secs(8), async {
        while let Some(line) = core.lines.recv().await {
            log.push_str(&line);
            log.push('\n');
            if line.contains("Servers ready") {
                return;
            }
        }
        panic!("managed fixture exited before readiness");
    })
    .await
    .unwrap();
    log
}

#[cfg(target_os = "linux")]
async fn submit_credentials(fixture: &Fixture, password: &str, rejected: &str) -> (Value, Value) {
    let snapshot = fixture.get().await;
    let update = |password| {
        mutation(
            &snapshot,
            json!({"op":"upsert","grant":grant_with_credentials(FIRST,
                json!([{"protocol":"trojan","password":password}])
            )}),
        )
    };
    let (code, error) = fixture.post(update(rejected)).await;
    assert_eq!(code, 400);
    let (code, receipt) = fixture.post(update(password)).await;
    assert_eq!(code, 200);
    (error, receipt)
}

#[cfg(target_os = "linux")]
async fn probe_credentials(
    fixture: &Fixture,
    tcp: std::net::SocketAddr,
    password: &str,
    rejected: &str,
) -> Value {
    exchange(
        &mut trojan(fixture.trojan, tcp, password).await,
        b"abc",
        b"abc",
    )
    .await;
    closed(&mut trojan(fixture.trojan, tcp, rejected).await).await;
    let snapshot = fixture.get().await;
    assert_eq!(snapshot["subjects"][0]["upload"], "3");
    snapshot
}

#[cfg(target_os = "linux")]
async fn stop_trace(core: &mut Process, log: &mut String) {
    core.signal(libc::SIGTERM);
    assert!(core.exit().await.success());
    timeout(Duration::from_secs(3), async {
        while let Some(line) = core.lines.recv().await {
            log.push_str(&line);
            log.push('\n');
        }
    })
    .await
    .unwrap();
}

#[cfg(target_os = "linux")]
fn check_secrets(password: &str, rejected: &str, log: String, args: Vec<u8>, responses: String) {
    for secret in [password, rejected, "fixture-token"] {
        assert!(
            !log.contains(secret),
            "credential disclosed in process logs"
        );
        assert!(
            !String::from_utf8_lossy(&args).contains(secret),
            "credential disclosed in argv"
        );
        assert!(
            !responses.contains(secret),
            "credential included in management response"
        );
    }
}

pub(super) async fn replace() {
    let mut fixture = Fixture::new();
    let _core = fixture.start().await;
    let grants: Vec<_> = grants();
    let add = mutation(
        &fixture.get().await,
        json!({"op":"replace","grants":grants}),
    );
    assert_tcp_rejects_large_body(fixture.public_api, add.to_string().len()).await;
    assert_eq!(fixture.post(add).await.0, 200);
    let applied = fixture.get().await;
    assert_eq!(applied["revision"], 1);
    assert_eq!(applied["subjects"].as_array().unwrap().len(), 4096);
}

pub(super) async fn rotate() {
    let mut fixture = Fixture::new();
    let (tcp, udp, _echo) = echoes().await;
    let mut core = fixture.start().await;
    let initial = initial_snapshot(&fixture, tcp).await;
    let add = add_grants(&fixture, &initial).await;
    let (mut first, mut second) = open_subjects(&fixture, tcp, udp).await;
    check_reload(&fixture).await;
    rotate_first(&fixture, &initial, tcp, &mut first).await;
    let _rotated = revoke_first(&fixture, tcp, &mut second).await;
    check_subjects(&fixture).await;
    core.signal(libc::SIGTERM);
    assert!(core.exit().await.success());
    restart(&mut fixture, add, initial, tcp).await;
}

async fn initial_snapshot(fixture: &Fixture, tcp: std::net::SocketAddr) -> Value {
    let initial = fixture.get().await;
    assert_eq!(initial["revision"], 0);
    closed(&mut vless(fixture.entry, tcp, FIRST_KEY, 1).await).await;
    assert_eq!(admin(&fixture.socket, "GET", Value::Null, &[]).await.0, 401);
    let public = TcpStream::connect(fixture.public_api).await.unwrap();
    assert_eq!(
        request_io(public, "GET", ENDPOINT, Value::Null, &[AUTH])
            .await
            .0,
        404
    );
    initial
}

async fn add_grants(fixture: &Fixture, initial: &serde_json::Value) -> Value {
    let add = mutation(
        initial,
        json!({"op":"replace","grants":[
            grant(FIRST, FIRST_KEY), grant(SECOND, SECOND_KEY)
        ]}),
    );
    assert_eq!(fixture.post(add.clone()).await.0, 200);
    assert_eq!(fixture.post(add.clone()).await.1["replay"], true);
    add
}

async fn open_subjects(
    fixture: &Fixture,
    tcp: std::net::SocketAddr,
    udp: std::net::SocketAddr,
) -> (TcpStream, TcpStream) {
    let mut first = vless(fixture.entry, tcp, FIRST_KEY, 1).await;
    let mut second = vless(fixture.entry, udp, SECOND_KEY, 2).await;
    exchange(&mut first, b"abc", b"\0\0abc").await;
    exchange(&mut second, b"\0\x03def", b"\0\0\0\x03def").await;
    (first, second)
}

async fn check_reload(fixture: &Fixture) {
    let (runtime, reload) = runtime_snapshot(fixture).await;
    reject_invalid(fixture, &runtime, &reload).await;
    reload_valid(fixture, &runtime, &reload).await;
    check_stale(fixture, reload).await;
}

async fn runtime_snapshot(fixture: &Fixture) -> (Value, Value) {
    let (status, runtime) =
        admin_at(&fixture.socket, "GET", "/v1/runtime", Value::Null, &[AUTH]).await;
    assert_eq!(status, 200);
    assert_eq!(runtime["ready"], true);
    let reload = json!({"epoch":runtime["epoch"],"generation":runtime["generation"]});
    (runtime, reload)
}

async fn reject_invalid(
    fixture: &Fixture,
    runtime: &serde_json::Value,
    reload: &serde_json::Value,
) {
    std::fs::write(&fixture.config, b"{").unwrap();
    assert_eq!(
        admin_at(
            &fixture.socket,
            "POST",
            "/v1/runtime/reload",
            reload.clone(),
            &[AUTH]
        )
        .await
        .0,
        422
    );
    assert_eq!(
        admin_at(&fixture.socket, "GET", "/v1/runtime", Value::Null, &[AUTH]).await,
        (200, runtime.clone())
    );
}

async fn reload_valid(fixture: &Fixture, runtime: &serde_json::Value, reload: &serde_json::Value) {
    fixture.write("managed-reloaded");
    let (status, applied) = admin_at(
        &fixture.socket,
        "POST",
        "/v1/runtime/reload",
        reload.clone(),
        &[AUTH],
    )
    .await;
    assert_eq!(status, 200);
    assert_ne!(runtime["generation"], applied["generation"]);
    assert_eq!(
        admin_at(&fixture.socket, "GET", "/v1/runtime", Value::Null, &[AUTH]).await,
        (
            200,
            json!({
                "epoch": applied["epoch"],
                "generation": applied["generation"],
                "ready": true,
                "anti_dpi_failures": 0
            })
        )
    );
}

async fn check_stale(fixture: &Fixture, reload: serde_json::Value) {
    assert_eq!(
        admin_at(
            &fixture.socket,
            "POST",
            "/v1/runtime/reload",
            reload,
            &[AUTH]
        )
        .await
        .0,
        409
    );
}

async fn rotate_first(
    fixture: &Fixture,
    initial: &serde_json::Value,
    tcp: std::net::SocketAddr,
    first: &mut tokio::net::TcpStream,
) {
    let after_reload = fixture.get().await;
    assert_eq!(after_reload["epoch"], initial["epoch"]);
    assert_eq!(after_reload["revision"], 1);
    let rotate = mutation(
        &after_reload,
        json!({"op":"upsert","grant":grant(FIRST, NEW_KEY)}),
    );
    assert_eq!(fixture.post(rotate).await.0, 200);
    closed(first).await;
    closed(&mut vless(fixture.entry, tcp, FIRST_KEY, 1).await).await;
}

async fn revoke_first(
    fixture: &Fixture,
    tcp: std::net::SocketAddr,
    second: &mut tokio::net::TcpStream,
) -> TcpStream {
    let mut first = vless(fixture.entry, tcp, NEW_KEY, 1).await;
    exchange(&mut first, b"gh", b"\0\0gh").await;
    let revoke = mutation(&fixture.get().await, json!({"op":"revoke","subject":FIRST}));
    assert_eq!(fixture.post(revoke).await.0, 200);
    closed(&mut first).await;
    exchange(second, b"\0\x02ij", b"\0\x02ij").await;
    first
}

async fn check_subjects(fixture: &Fixture) {
    let snapshot = fixture.get().await;
    for (index, subject) in [FIRST, SECOND].into_iter().enumerate() {
        let totals = &snapshot["subjects"][index];
        assert_eq!(totals["subject"], subject);
        assert_eq!(totals["upload"], "5");
        assert_eq!(totals["download"], "5");
    }
    assert!(!snapshot.to_string().contains(NEW_KEY));
}

async fn restart(
    fixture: &mut Fixture,
    add: serde_json::Value,
    initial: serde_json::Value,
    tcp: std::net::SocketAddr,
) {
    let _restarted = fixture.start().await;
    let restarted = fixture.get().await;
    assert_ne!(restarted["epoch"], initial["epoch"]);
    assert_eq!(restarted["revision"], 0);
    assert_eq!(fixture.post(add).await.0, 409);
    closed(&mut vless(fixture.entry, tcp, NEW_KEY, 1).await).await;
}

fn grants() -> Vec<Value> {
    (0..4096)
        .map(|index| {
            let base = 0x963aad48378343c0947aa30c81730000_u128;
            let subject = Uuid::from_u128(base + index).to_string();
            let credentials = (0..4)
                .map(|key| {
                    let password = format!("{index:04x}{key}{}", "a".repeat(123));
                    json!({"protocol":"naiveproxy","username":"a".repeat(32),"password":password})
                })
                .collect();
            grant_with_credentials(&subject, Value::Array(credentials))
        })
        .collect()
}
