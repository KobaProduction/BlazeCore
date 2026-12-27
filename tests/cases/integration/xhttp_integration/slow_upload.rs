use super::*;

pub(super) async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
    socket2::SockRef::from(&listener).set_recv_buffer_size(65536)?;
    let target: SocketAddr = ([127, 0, 0, 1], listener.local_addr()?.port()).into();
    let size = 16 * 1024 * 1024;
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(consume(listener, size));
    let remote = port();
    let socks_port = port();
    let _blazecore = start_server(remote).await?;
    let _xray = start_client(remote, socks_port).await?;
    let socks = ([127, 0, 0, 1], socks_port).into();
    xray::wait_socks(socks).await?;
    tokio::time::timeout(Duration::from_secs(25), send(socks, target, size, tasks)).await??;
    Ok(())
}

async fn consume(listener: tokio::net::TcpListener, size: usize) {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut received = 0;
    let mut buffer = [0; 16 * 1024];
    while received < size {
        let len = socket.read(&mut buffer).await.unwrap();
        assert_ne!(len, 0, "upload ended after {received} bytes");
        assert!(buffer[..len].iter().all(|byte| *byte == 73));
        received += len;
        tokio::time::sleep(Duration::from_millis(8)).await;
    }
    socket.write_all(b"ok").await.unwrap();
}

async fn start_server(
    remote: u16,
) -> fixture::Result<(
    blazecore_test_support::process::ProcessGuard,
    tempfile::NamedTempFile,
)> {
    let server = start_blazecore_server(&serde_json::to_string(&json!([
        {"address":format!("0.0.0.0:{remote}"),"protocol":{"type":"xhttp","path":"/slow",
            "protocol":{"type":"vless","user_id":UUID}}}
    ]))?)?;
    tokio::time::timeout(Duration::from_secs(10), async {
        while tokio::net::TcpStream::connect(("127.0.0.1", remote))
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    Ok(server)
}
async fn start_client(remote: u16, socks_port: u16) -> fixture::Result<xray::Peer> {
    let client = xray::start(json!({
        "log":{"loglevel":"warning"},
        "inbounds":[{"listen":"0.0.0.0","port":socks_port,"protocol":"socks","settings":{"auth":"noauth"}}],
        "outbounds":[{"protocol":"vless","settings":{"vnext":[{
            "address":"127.0.0.1","port":remote,"users":[{"id":UUID,"encryption":"none"}]
        }]},"streamSettings":{"network":"xhttp","security":"none",
            "xhttpSettings":{"path":"/slow","mode":"packet-up"}}}]
    })).await?;
    Ok(client)
}

async fn send(
    socks: std::net::SocketAddr,
    target: std::net::SocketAddr,
    size: usize,
    mut tasks: tokio::task::JoinSet<()>,
) -> std::io::Result<()> {
    let mut stream = xray::connect(socks, target).await?;
    stream.write_all(&vec![73; size]).await?;
    let mut response = [0; 2];
    stream.read_exact(&mut response).await?;
    assert_eq!(&response, b"ok");
    tasks.join_next().await.unwrap().unwrap();
    Ok::<_, std::io::Error>(())
}
