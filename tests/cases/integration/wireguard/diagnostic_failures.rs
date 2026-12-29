use super::*;
use futures::StreamExt;
use tokio_tungstenite::{WebSocketStream, client_async, tungstenite::client::IntoClientRequest};

#[tokio::test]
async fn rejected_tcp_dial_correlates_http_traffic_with_core_websocket() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = control_path(directory.path());
    let socket = std::net::TcpListener::bind("127.0.0.1:0")?;
    let address = socket.local_addr()?;
    let config = json!([{"clash_api_path":path,"secret":SECRET,"management_api":true},
        {"name":"managed","address":address.to_string(),"protocol":{"type":"vless","managed_users":true}}]);
    drop(socket);
    let _server = support::start(&config)?;
    timeout(Duration::from_secs(30), check(&path, address.port())).await?
}

async fn core_socket(path: &Path) -> WebSocketStream<ControlStream> {
    let url = "ws://localhost/logs?channel=core&level=warning&component=blazecore::routing";
    let mut request = url.into_client_request().unwrap();
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {SECRET}").parse().unwrap());
    let (mut socket, _) = client_async(request, control_stream(path).await)
        .await
        .unwrap();
    assert_eq!(frame(&mut socket).await["event"], "runtime_state");
    socket
}

async fn frame(socket: &mut WebSocketStream<ControlStream>) -> Value {
    let message = socket.next().await.unwrap().unwrap();
    serde_json::from_str(message.to_text().unwrap()).unwrap()
}

async fn check(path: &Path, port: u16) -> io::Result<()> {
    grant(path).await;
    let mut socket = core_socket(path).await;
    let uri = "/logs?channel=traffic&level=warning&device_id=phone&details=destination";
    let mut logs = diagnostics::Stream::start(path, uri).await;
    // Keep the address reserved and non-listening while the proxy dials.
    let target = tokio::net::TcpSocket::new_v4()?;
    target.bind("127.0.0.1:0".parse().unwrap())?;
    let destination = target.local_addr()?.port();
    let _stream = rejected(port, destination).await?;
    let traffic = logs.read().await;
    let core = frame(&mut socket).await;
    assert_eq!(
        traffic["data"]["destination"]["port"],
        destination.to_string()
    );
    check_events(&traffic, &core);
    Ok(())
}

fn check_events(traffic: &Value, core: &Value) {
    assert_eq!(traffic["data"]["event"], "dial_failed");
    assert_eq!(traffic["identity"]["device_id"], "phone");
    assert!(traffic["data"]["phase"].is_string());
    assert_eq!(traffic["trace_id"].as_str().unwrap().len(), 32);
    assert_eq!(traffic["trace_id"], core["trace_id"]);
    assert_eq!(traffic["span_id"], core["span_id"]);
    assert_ne!(traffic["span_id"], traffic["parent_span_id"]);
    assert_eq!(core["level"], "warning");
    assert!(!core.to_string().contains("127.0.0.1"));
    for value in [traffic, core] {
        assert!(!value.to_string().contains(A));
        assert!(!value.to_string().contains("sentinel-payload"));
    }
}

async fn rejected(entry: u16, destination: u16) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect(("127.0.0.1", entry)).await?;
    let mut request = vec![0];
    request.extend(uuid::Uuid::parse_str(A).unwrap().as_bytes());
    request.extend([0, 1]);
    request.extend(destination.to_be_bytes());
    request.extend([1, 127, 0, 0, 1]);
    request.extend(b"sentinel-payload");
    stream.write_all(&request).await?;
    Ok(stream)
}
