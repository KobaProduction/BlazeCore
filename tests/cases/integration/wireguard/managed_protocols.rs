use super::*;

fn server_entry(port: u16, kind: &str) -> Value {
    let mut entry = config::server(port);
    entry["address"] = json!(format!("127.0.0.1:{port}"));
    entry["name"] = json!(format!("edge-{kind}"));
    entry["protocol"] = json!({"type":kind,"managed_users":true});
    if kind == "vmess" {
        entry["protocol"]["cipher"] = json!("aes-128-gcm");
    }
    if kind == "hysteria2" {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        entry["transport"] = json!("quic");
        entry["quic_settings"] = json!({"cert":cert.cert.pem(),"key":cert.signing_key.serialize_pem(),"num_endpoints":1,"alpn_protocols":["h3"]});
    }
    entry
}

async fn provision(path: &Path) {
    ready(path).await;
    let state = get(path, ACCESS).await;
    let credentials = json!([
        {"protocol":"vmess","uuid":A,"device_id":"phone"},
        {"protocol":"trojan","password":"fixture-trojan","device_id":"phone"},
        {"protocol":"hysteria2","password":"fixture-quic","device_id":"tablet"}
    ]);
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 180;
    let grant = json!({"subject":SUBJECT,"credentials":credentials,"expires_at":expires});
    let body = json!({"epoch":state["epoch"],"revision":0,"change":{"op":"upsert","grant":grant}});
    post(path, ACCESS, body, 200).await;
}

async fn mixed(path: &Path, ports: [u16; 3]) -> io::Result<()> {
    provision(path).await;
    let address = |i: usize| format!("127.0.0.1:{}", ports[i]);
    upload(json!({"address":address(0),"protocol":{"type":"vmess","user_id":A,"cipher":"aes-128-gcm"}})).await?;
    upload(json!({"address":address(1),"protocol":{"type":"trojan","password":"fixture-trojan"}}))
        .await?;
    upload(json!({"address":address(2),"transport":"quic","quic_settings":{"verify":false,"sni_hostname":"localhost","num_endpoints":1},"protocol":{"type":"hysteria2","password":"fixture-quic"}})).await?;
    verify(path).await;
    Ok(())
}

async fn verify(path: &Path) {
    let detail = post(path, TRAFFIC, json!({"group_by":"detail"}), 200).await;
    assert!(!detail.to_string().contains("fixture-"));
    let rows = detail["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 3, "{detail}");
    for (row, kind) in rows.iter().zip(["vmess", "trojan", "hysteria2"]) {
        assert_eq!(row["subject_id"], SUBJECT);
        assert_eq!(row["inbound_tag"], format!("edge-{kind}"));
        assert_eq!(row["protocol"], kind);
        assert_eq!(row["uplink_bytes"], "4");
    }
    let query = json!({"group_by":"device","filter":{"subject_id":SUBJECT}});
    let devices = post(path, TRAFFIC, query, 200).await;
    assert_eq!(devices["rows"][0]["uplink_bytes"], "8");
    assert_eq!(devices["rows"][1]["uplink_bytes"], "4");
    assert_eq!(get(path, ACCESS).await["subjects"][0]["upload"], "12");
}

#[tokio::test]
async fn subscription_across_tcp_and_quic() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let path = control_path(directory.path());
    let vmess = std::net::TcpListener::bind("127.0.0.1:0")?;
    let trojan = std::net::TcpListener::bind("127.0.0.1:0")?;
    let quic = UdpSocket::bind("127.0.0.1:0")?;
    let ports = [
        vmess.local_addr()?.port(),
        trojan.local_addr()?.port(),
        quic.local_addr()?.port(),
    ];
    let config = json!([{"clash_api_path":path,"secret":SECRET,"management_api":true},
        server_entry(ports[0],"vmess"),server_entry(ports[1],"trojan"),server_entry(ports[2],"hysteria2")]);
    drop((vmess, trojan, quic));
    let _server = support::start(&config)?;
    timeout(Duration::from_secs(40), mixed(&path, ports)).await?
}
