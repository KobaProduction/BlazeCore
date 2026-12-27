use super::*;
use crate::address::NetLocation;
use crate::async_stream::{AsyncFlushMessage, AsyncReadMessage, AsyncWriteMessage};
use crate::tcp::tcp_client_handler_factory::create_tcp_client_handler;
use serde_json::{Value, json};
use std::future::poll_fn;
use std::pin::Pin;
use tokio::io::DuplexStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Debug)]
struct CaptureName {
    inner: Arc<dyn rustls::server::ResolvesServerCert>,
    names: Arc<std::sync::Mutex<Vec<Option<String>>>>,
}
impl rustls::server::ResolvesServerCert for CaptureName {
    fn resolve(
        &self,
        hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        self.names
            .lock()
            .unwrap()
            .push(hello.server_name().map(str::to_owned));
        self.inner.resolve(hello)
    }
}
#[derive(Clone, Copy)]
enum IdentityPath {
    Tcp,
    Udp,
    Xhttp,
}

#[tokio::test]
async fn verification_uses_hop_identity_even_without_wire_sni() {
    check_hop_identity(IdentityPath::Tcp).await;
}

#[tokio::test]
async fn udp_verification_uses_hop_identity_even_without_wire_sni() {
    check_hop_identity(IdentityPath::Udp).await;
}

#[tokio::test]
async fn xhttp_inner_tls_keeps_hop_identity_without_default_sni() {
    check_hop_identity(IdentityPath::Xhttp).await;
}

async fn check_hop_identity(path: IdentityPath) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for nested in [false, true] {
            check_identity_cases(path, nested).await;
        }
    })
    .await
    .unwrap();
}
type Case = (
    &'static str,
    &'static str,
    &'static str,
    Option<&'static str>,
);
fn cases(suppress_default: bool) -> [Case; 7] {
    let default = (!suppress_default).then_some("localhost");
    [
        ("localhost:443", "", "localhost", default),
        ("localhost:443", "null", "localhost", None),
        ("127.0.0.1:443", "", "127.0.0.1", None),
        ("127.0.0.1:443", "null", "127.0.0.1", None),
        ("[::1]:443", "null", "::1", None),
        (
            "localhost:443",
            "override.test",
            "override.test",
            Some("override.test"),
        ),
        (
            "127.0.0.1:443",
            "override.test",
            "override.test",
            Some("override.test"),
        ),
    ]
}
type Names = Arc<std::sync::Mutex<Vec<Option<String>>>>;
struct Identity {
    path: IdentityPath,
    nested: bool,
    hop: NetLocation,
    sni: &'static str,
    wire_sni: Option<&'static str>,
}
impl Identity {
    async fn check(&self, name: &str, correct: bool) {
        let (server, roots, names) = certificate(name);
        let handler = crate::rustls_config_util::with_test_roots(roots, || self.handler());
        let (io, peer) = tokio::io::duplex(65536);
        let task = tokio::spawn(serve(server, peer, self.nested, self.path));
        // The TLS server may still be flushing session tickets after the client writes.
        let tcp = if matches!(self.path, IdentityPath::Udp) {
            self.udp(handler, io, correct).await;
            None
        } else {
            self.tcp(handler, io, correct).await
        };
        assert_eq!(task.await.unwrap(), correct);
        drop(tcp);
        self.verify_names(names);
    }
    fn verify_names(&self, names: Names) {
        let mut expected_names = Vec::new();
        if self.nested {
            expected_names.push(Some("outer.test".to_owned()));
        }
        expected_names.push(self.wire_sni.map(str::to_owned));
        assert_eq!(*names.lock().unwrap(), expected_names);
    }
    fn config(&self) -> Value {
        let protocol = if matches!(self.path, IdentityPath::Udp) {
            json!({"type":"vless","user_id":"00000000-0000-4000-8000-000000000000","udp_enabled":true})
        } else {
            json!({"type":"noop"})
        };
        let mut config = json!({
            "type":"tls","verify":true,"tls_buffer_size":1024,"protocol":protocol
        });
        match self.sni {
            "" => {}
            "null" => config["sni_hostname"] = serde_json::Value::Null,
            name => config["sni_hostname"] = json!(name),
        }
        if self.nested {
            config = json!({
                "type":"tls","verify":true,"sni_hostname":"outer.test","protocol":config
            });
        }
        config
    }
    fn handler(&self) -> Handler {
        let config = self.config();
        let resolver = Arc::new(crate::resolver::NativeResolver::new());
        if matches!(self.path, IdentityPath::Xhttp) {
            self.xhttp(config, resolver)
        } else {
            create_tcp_client_handler(
                crate::config::test_support::from_json(config).unwrap(),
                &self.hop,
                resolver,
            )
            .unwrap()
        }
    }
    fn xhttp(&self, config: Value, resolver: Arc<dyn crate::resolver::Resolver>) -> Handler {
        let protocol: crate::config::ClientProxyConfig = serde_json::from_value(config).unwrap();
        let config = crate::config::test_support::from_json(serde_json::json!({
            "address": self.hop.to_string(),
            "protocol": {"type": "xhttp", "protocol": protocol}
        }))
        .unwrap();
        crate::xhttp::connector::build(
            &config,
            resolver,
            &crate::resources::test_support::new_scope(Default::default()),
        )
        .unwrap()
        .unwrap()
        .1
    }
    async fn udp(&self, handler: Handler, io: DuplexStream, correct: bool) {
        let result = handler
            .setup_client_udp_bidirectional(
                Box::new(io),
                NetLocation::from_str("192.0.2.1:53", None).unwrap().into(),
            )
            .await;
        self.assert_result(&result, correct);
        if let Ok(stream) = result {
            exchange_udp(stream).await;
        }
    }
    async fn tcp(
        &self,
        handler: Handler,
        io: DuplexStream,
        correct: bool,
    ) -> Option<TcpClientSetupResult> {
        let result = handler
            .setup_client_tcp_stream(
                Box::new(io),
                NetLocation::from_str("not-the-certificate.test:80", None)
                    .unwrap()
                    .into(),
            )
            .await;
        self.assert_result(&result, correct);
        let mut result = result.ok()?;
        result.client_stream.write_all(&[42]).await.unwrap();
        result.client_stream.flush().await.unwrap();
        Some(result)
    }
    fn assert_result<T, E>(&self, result: &Result<T, E>, correct: bool) {
        assert_eq!(
            result.is_ok(),
            correct,
            "hop {}, SNI {:?}",
            self.hop,
            self.sni
        );
    }
}
async fn exchange_udp(mut stream: Box<dyn AsyncMessageStream>) {
    poll_fn(|cx| Pin::new(&mut stream).poll_write_message(cx, &[42]))
        .await
        .unwrap();
    poll_fn(|cx| Pin::new(&mut stream).poll_flush_message(cx))
        .await
        .unwrap();
    let mut response = [0; 1];
    let mut response = tokio::io::ReadBuf::new(&mut response);
    poll_fn(|cx| Pin::new(&mut stream).poll_read_message(cx, &mut response))
        .await
        .unwrap();
    assert_eq!(response.filled(), &[43]);
}

fn certificate(certificate_name: &str) -> (rustls::ServerConfig, rustls::RootCertStore, Names) {
    let cert =
        rcgen::generate_simple_self_signed(vec![certificate_name.into(), "outer.test".into()])
            .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.cert.der().clone()).unwrap();
    let mut server = server_config(&cert);
    let names = Arc::new(std::sync::Mutex::new(Vec::new()));
    server.cert_resolver = Arc::new(CaptureName {
        inner: server.cert_resolver,
        names: names.clone(),
    });
    (server, roots, names)
}
fn server_config(cert: &rcgen::CertifiedKey<rcgen::KeyPair>) -> rustls::ServerConfig {
    rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .unwrap()
}
async fn serve(
    server: rustls::ServerConfig,
    peer: DuplexStream,
    nested: bool,
    path: IdentityPath,
) -> bool {
    let server = Arc::new(server);
    let mut stream: Box<dyn AsyncStream> = Box::new(peer);
    for _ in 0..if nested { 2 } else { 1 } {
        let Some(tls) = handshake(stream, server.clone()).await else {
            return false;
        };
        stream = tls;
    }
    if matches!(path, IdentityPath::Udp) {
        read_udp(stream).await;
    } else {
        let mut byte = [0];
        stream.read_exact(&mut byte).await.unwrap();
        assert_eq!(byte, [42]);
    }
    true
}
async fn handshake(
    stream: Box<dyn AsyncStream>,
    server: Arc<rustls::ServerConfig>,
) -> Option<Box<dyn AsyncStream>> {
    let conn = TlsConnection::new(rustls::ServerConnection::new(server.clone()).unwrap());
    let tls = CryptoTlsStream::handshake(stream, conn, TlsReadMode::Stream, &[])
        .await
        .ok()?;
    Some(Box::new(tls))
}
async fn read_udp(mut stream: Box<dyn AsyncStream>) {
    let mut request = [0; 29];
    stream.read_exact(&mut request).await.unwrap();
    assert_eq!(
        &request[..18],
        &[0, 0, 0, 0, 0, 0, 0, 64, 0, 128, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    assert_eq!(&request[18..], &[2, 0, 53, 1, 192, 0, 2, 1, 0, 1, 42]);
    stream.write_all(&[0, 0, 0, 1, 43]).await.unwrap();
    stream.flush().await.unwrap();
}

async fn check_identity_cases(path: IdentityPath, nested: bool) {
    for (address, sni, expected, wire_sni) in cases(nested || matches!(path, IdentityPath::Xhttp)) {
        let identity = Identity {
            path,
            nested,
            hop: NetLocation::from_str(address, None).unwrap(),
            sni,
            wire_sni,
        };
        identity.check(expected, true).await;
        identity.check("wrong.test", false).await;
    }
}
