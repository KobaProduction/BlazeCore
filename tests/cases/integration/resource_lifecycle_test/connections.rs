use super::*;

pub(super) async fn replacement_connection(proxy_port: u16) -> tokio::net::TcpStream {
    loop {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", proxy_port)).await
            && round_trip(&mut stream, b"replacement admitted")
                .await
                .is_ok()
        {
            return stream;
        }
        sleep(Duration::from_millis(10)).await;
    }
}

pub(super) async fn check_replacement(
    proxy_port: u16,
    mut connections: Vec<TcpStream>,
    mut byte: [u8; 1],
) -> io::Result<()> {
    for stream in &mut connections {
        round_trip(stream, b"still active").await?;
    }
    drop(connections.pop().unwrap());
    let mut replacement =
        timeout(Duration::from_secs(3), replacement_connection(proxy_port)).await?;
    round_trip(&mut connections[0], b"survivor still active").await?;
    round_trip(&mut replacement, b"replacement still active").await?;
    let result = timeout(Duration::from_secs(2), async {
        let mut rejected = TcpStream::connect(("127.0.0.1", proxy_port)).await?;
        rejected.read(&mut byte).await
    })
    .await?;
    assert!(matches!(result, Ok(0) | Err(_)));
    Ok(())
}

pub(super) async fn fill_capacity(proxy_port: u16) -> io::Result<Vec<TcpStream>> {
    loop {
        let mut streams = Vec::new();
        for _ in 0..2 {
            let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await?;
            if round_trip(&mut stream, b"accepted").await.is_err() {
                break;
            }
            streams.push(stream);
        }
        if streams.len() == 2 {
            return Ok::<_, io::Error>(streams);
        }
        drop(streams);
        sleep(Duration::from_millis(10)).await;
    }
}

pub(super) async fn connect_after_reload(replacement_port: u16) -> tokio::net::TcpStream {
    loop {
        if let Ok(stream) = TcpStream::connect(("127.0.0.1", replacement_port)).await {
            break stream;
        }
        sleep(Duration::from_millis(20)).await;
    }
}

pub(super) async fn check_default_capacity(proxy_port: u16) -> io::Result<()> {
    let mut connections = Vec::new();
    for _ in 0..520 {
        let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).await?;
        round_trip(&mut stream, b"admitted").await?;
        connections.push(stream);
    }
    round_trip(&mut connections[0], b"still active").await?;
    round_trip(connections.last_mut().unwrap(), b"also active").await?;
    Ok(())
}

pub(super) fn change_port(file: &tempfile::NamedTempFile) -> io::Result<u16> {
    let reserved = std::net::TcpListener::bind("127.0.0.1:0")?;
    let replacement_port = reserved.local_addr()?.port();
    drop(reserved);
    let mut replacement: serde_json::Value = serde_json::from_slice(&std::fs::read(file.path())?)?;
    replacement["inbounds"]["inbound-0000"]["listen"] =
        format!("0.0.0.0:{replacement_port}").into();
    std::fs::write(file.path(), replacement.to_string())?;
    Ok(replacement_port)
}

pub(super) async fn after_reload(
    replacement_port: u16,
    mut existing: tokio::net::TcpStream,
) -> io::Result<()> {
    let mut replacement = timeout(
        Duration::from_secs(10),
        connect_after_reload(replacement_port),
    )
    .await?;
    round_trip(&mut existing, b"after reload").await?;
    round_trip(&mut replacement, b"new generation").await?;
    let mut byte = [0];
    let closed = timeout(Duration::from_secs(8), existing.read(&mut byte)).await?;
    assert!(
        matches!(closed, Ok(0) | Err(_)),
        "old generation survived its grace deadline"
    );
    round_trip(&mut replacement, b"still active").await?;
    Ok(())
}
