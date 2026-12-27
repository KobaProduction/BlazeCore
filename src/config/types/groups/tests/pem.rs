use super::*;
#[test]
fn test_named_pem() {
    // Test with path
    let pem_with_path = NamedPem {
        pem: "my-server-pem".to_string(),
        source: PemSource::Path("/etc/certs/server.pem".to_string()),
    };

    let json = serde_json::to_string(&pem_with_path).unwrap();
    println!("NamedPem with path JSON:\n{json}");
    assert!(json.contains(r#""pem":"my-server-pem""#));
    assert!(json.contains(r#""path":"/etc/certs/server.pem""#));

    let deserialized: NamedPem = serde_json::from_str(&json).unwrap();
    assert_eq!(deserialized.pem, "my-server-pem");
    match deserialized.source {
        PemSource::Path(p) => assert_eq!(p, "/etc/certs/server.pem"),
        _ => panic!("Expected Path source"),
    }
    assert_pem_data();
}
fn assert_pem_data() {
    let pem_with_data = NamedPem {
            pem: "inline-pem".to_string(),
            source: PemSource::Data(
                "-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJAKHHI...\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\nMIIEvQ...\n-----END PRIVATE KEY-----".to_string(),
            ),
        };

    let json = serde_json::to_string(&pem_with_data).unwrap();
    println!("NamedPem with data JSON:\n{json}");
    assert!(json.contains(r#""pem":"inline-pem""#));
    assert!(json.contains(r#""data":"#));
    assert!(json.contains("-----BEGIN CERTIFICATE-----"));
    assert!(json.contains("-----BEGIN PRIVATE KEY-----"));
    assert_inline(serde_json::from_str(&json).unwrap(), "inline-pem");
}

fn assert_inline(deserialized: NamedPem, name: &str) {
    assert_eq!(deserialized.pem, name);
    match deserialized.source {
        PemSource::Data(d) => {
            assert!(d.contains("-----BEGIN CERTIFICATE-----"));
            assert!(d.contains("-----BEGIN PRIVATE KEY-----"));
        }
        _ => panic!("Expected Data source"),
    }
}

#[test]
fn test_named_pem_invalid_json() {
    for (input, message) in [
        (r#"{"path":"/etc/certs/server.pem"}"#, "missing field `pem`"),
        (r#"{"pem":"my-pem"}"#, "must have either 'path' or 'data'"),
        (
            r#"{
  "pem": "my-pem",
  "path": "/etc/certs/server.pem",
  "data": "-----BEGIN CERTIFICATE-----"
}"#,
            "cannot have both 'path' and 'data'",
        ),
    ] {
        let error = serde_json::from_str::<NamedPem>(input).unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
    }
}
#[test]
fn test_config_with_named_pems() {
    let pem_config = Config::NamedPem(NamedPem {
        pem: "web-server-pem".to_string(),
        source: PemSource::Path("/etc/certs/web.pem".to_string()),
    });
    let pem = roundtrip(pem_config);
    assert_eq!(pem.pem, "web-server-pem");
    match pem.source {
        PemSource::Path(p) => assert_eq!(p, "/etc/certs/web.pem"),
        _ => panic!("Expected Path source"),
    }
    let pem_config_data = Config::NamedPem(NamedPem {
            pem: "web-server-pem-data".to_string(),
            source: PemSource::Data("-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----".to_string()),
        });
    assert_inline(roundtrip(pem_config_data), "web-server-pem-data");
}
fn roundtrip(pem: Config) -> NamedPem {
    let json = serde_json::to_string(&pem).unwrap();
    let Config::NamedPem(pem) = serde_json::from_str(&json).unwrap() else {
        panic!("Expected NamedPem config");
    };
    pem
}
