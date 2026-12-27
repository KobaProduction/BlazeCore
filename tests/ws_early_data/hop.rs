use super::*;

pub(super) async fn send_banner(listener: TcpListener) {
    let (mut connection, _) = listener.accept().await.unwrap();
    connection.write_all(b"server-first banner").await.unwrap();
    let mut data = [0; 5];
    connection.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"reply");
}

pub(super) fn hop_server(hop_port: u16, ws_port: u16, target: SocketAddr) -> Value {
    let protocol = json!({
        "type": "ws",
        "targets": [{
            "matching_path": "/ws",
            "max_early_data": 2048,
            "early_data_header_name": "Sec-WebSocket-Protocol",
            "protocol": {"type": "forward", "targets": target.to_string()}
        }]
    });
    json!([
        {"address": format!("0.0.0.0:{hop_port}"), "protocol": {"type": "socks"}},
        {"address": format!("0.0.0.0:{ws_port}"), "protocol": protocol}
    ])
}

pub(super) fn hop_client(hop_port: u16, ws_port: u16, client_port: u16) -> Value {
    json!([{
        "address": format!("0.0.0.0:{client_port}"),
        "protocol": {"type": "socks"},
        "rules": [{
            "masks": "0.0.0.0/0",
            "action": "allow",
            "client_chain": [
                {
                    "address": format!("127.0.0.1:{hop_port}"),
                    "protocol": {"type": "socks"}
                },
                ws_hop(ws_port)
            ]
        }]
    }])
}

pub(super) async fn verify_banner(client_port: u16, target: SocketAddr) -> io::Result<TcpStream> {
    let mut stream = xray::connect(([127, 0, 0, 1], client_port).into(), target).await?;
    let mut banner = [0; 19];
    stream.read_exact(&mut banner).await?;
    assert_eq!(&banner, b"server-first banner");
    stream.write_all(b"reply").await?;
    Ok(stream)
}

fn ws_hop(ws_port: u16) -> Value {
    json!({
        "address": format!("127.0.0.1:{ws_port}"),
        "protocol": {
            "type": "ws",
            "matching_path": "/ws",
            "matching_headers": {"Host": "localhost"},
            "max_early_data": 2048,
            "early_data_header_name": "Sec-WebSocket-Protocol",
            "protocol": {"type": "portforward"}
        }
    })
}
