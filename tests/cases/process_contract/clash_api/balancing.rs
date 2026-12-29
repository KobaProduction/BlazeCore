use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicU16, Ordering},
};

const OK: u16 = 204;
const UNAVAILABLE: u16 = 503;

async fn dynamic_east(fixture: &mut Fixture, initial: u16) -> Arc<AtomicU16> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    fixture.outbound_mut()["client_chains"][0]["chain"][0]["address"] = json!(address);
    let status = Arc::new(AtomicU16::new(initial));
    let server = tokio::spawn(serve_east(listener, status.clone()));
    fixture._egress.push(AbortOnDropHandle::new(server));
    status
}

async fn serve_east(listener: TcpListener, current: Arc<AtomicU16>) {
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            result = listener.accept() => {
                let (socket, _) = result.unwrap();
                tasks.spawn(respond(socket, current.load(Ordering::Relaxed)));
            }
            _ = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
}

async fn respond(mut socket: TcpStream, status: u16) -> std::io::Result<()> {
    read_greeting(&mut socket).await?;
    let mut prefix = [0; 4];
    socket.read_exact(&mut prefix).await?;
    if &prefix == b"HEAD" {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await?);
        }
        let response = format!("HTTP/1.1 {status} Test\r\nConnection: close\r\n\r\n");
        return socket.write_all(response.as_bytes()).await;
    }
    assert_eq!(&prefix, b"ping");
    socket.write_all(b"Eing").await?;
    tokio::io::copy(&mut socket, &mut tokio::io::sink()).await?;
    Ok(())
}

fn configure(fixture: &mut Fixture, strategy: &str) {
    let group = fixture.outbound_mut();
    group.as_object_mut().unwrap().remove("default");
    group["type"] = json!(strategy);
    group["url"] = json!("http://probe.invalid/");
    group["lazy"] = json!(false);
    group["interval"] = json!(1);
    group["timeout"] = json!(900);
}

async fn wait_for(fixture: &Fixture, check: impl Fn(&Value) -> bool) {
    timeout(Duration::from_secs(8), async {
        loop {
            let (code, group) = api(fixture.api, "GET", "/proxies/outbound", Value::Null).await;
            assert_eq!(code, 200);
            if check(&group) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .expect("group did not reach expected state");
}

async fn assert_sequence(fixture: &Fixture, markers: &[u8]) {
    for &marker in markers {
        drop(flow(fixture.entry, marker).await);
    }
}

#[tokio::test]
async fn no_route_survives_total_failure_until_a_member_recovers() {
    let mut fixture = Fixture::new().await;
    configure(&mut fixture, "fallback");
    let east = dynamic_east(&mut fixture, UNAVAILABLE).await;
    drop(fixture._egress.remove(1));
    let mut process = fixture.start().await;
    wait_for(&fixture, |group| {
        group["health"] == "unavailable" && group["now"].is_null()
    })
    .await;
    east.store(OK, Ordering::Relaxed);
    wait_for(&fixture, |group| group["now"] == "east").await;
    drop(flow(fixture.entry, b'E').await);
    fixture.stop(&mut process).await;
}

async fn health(fixture: &Fixture, east: &str) {
    wait_for(fixture, |group| {
        let members = &group["members"];
        members[0]["health"] == east && members[1]["health"] == "healthy"
    })
    .await;
}

#[tokio::test]
async fn checked_rotation_survives_rejection_disconnect_and_recovery() {
    let mut fixture = Fixture::new().await;
    configure(&mut fixture, "round-robin");
    let east = dynamic_east(&mut fixture, OK).await;
    let mut process = fixture.start().await;
    health(&fixture, "healthy").await;
    assert_sequence(&fixture, b"EWEWEW").await;
    east.store(UNAVAILABLE, Ordering::Relaxed);
    health(&fixture, "dead").await;
    assert_sequence(&fixture, b"WWWWWW").await;
    east.store(OK, Ordering::Relaxed);
    health(&fixture, "healthy").await;
    drop(flow(fixture.entry, b'E').await);
    drop(fixture._egress.pop().unwrap());
    health(&fixture, "dead").await;
    drop(flow(fixture.entry, b'W').await);
    fixture.stop(&mut process).await;
}

#[tokio::test]
async fn priority_and_explicit_backup_fail_over_and_return_to_primary() {
    for strategy in ["fallback", "url-test"] {
        let mut fixture = Fixture::new().await;
        configure(&mut fixture, strategy);
        fixture.outbound_mut()["fallback"] = json!("west");
        fixture.outbound_mut()["expected_status"] = json!("204");
        let east = dynamic_east(&mut fixture, 200).await;
        let mut process = fixture.start().await;
        health(&fixture, "dead").await;
        let mut existing = flow(fixture.entry, b'W').await;
        east.store(OK, Ordering::Relaxed);
        health(&fixture, "healthy").await;
        drop(flow(fixture.entry, b'E').await);
        check_flow(&mut existing, b'W').await;
        fixture.stop(&mut process).await;
    }
}

#[tokio::test]
async fn least_load_tracks_live_connections_and_releases_closed_streams() {
    let mut fixture = Fixture::new().await;
    configure(&mut fixture, "least-load");
    let mut process = fixture.start().await;
    health(&fixture, "healthy").await;
    let east = flow(fixture.entry, b'E').await;
    let west = flow(fixture.entry, b'W').await;
    wait_for(&fixture, |group| group["members"][1]["activeLoad"] == 1).await;
    drop(west);
    wait_for(&fixture, |group| group["members"][1]["activeLoad"] == 0).await;
    drop(flow(fixture.entry, b'W').await);
    drop(east);
    fixture.stop(&mut process).await;
}
