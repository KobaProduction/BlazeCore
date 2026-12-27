//! Local HTTP/HTTPS test servers
//!
//! This module provides simple HTTP and HTTPS servers with configurable TLS versions
//! for testing protocol behavior with different TLS scenarios.

use aws_lc_rs::digest::{Context, SHA256};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::body::Frame;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, pem::PemObject};
use std::convert::Infallible;
use std::fs::File;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;

#[must_use = "the server stops when its guard is dropped"]
pub struct TestServer {
    task: JoinHandle<()>,
    address: SocketAddr,
}

impl TestServer {
    fn new(task: JoinHandle<()>, address: SocketAddr) -> Self {
        Self { task, address }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn socket_addr(ip: &str, port: u16) -> std::io::Result<SocketAddr> {
    let ip = ip
        .parse::<IpAddr>()
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidInput, error))?;
    Ok(SocketAddr::new(ip, port))
}

pub async fn start_udp_echo_server(ip: &str, port: u16) -> std::io::Result<TestServer> {
    start_udp_echo_server_with_suffix(ip, port, b" [ECHO]").await
}

pub async fn start_udp_echo_server_with_suffix(
    ip: &str,
    port: u16,
    suffix: &[u8],
) -> std::io::Result<TestServer> {
    let suffix = suffix.to_vec();
    start_udp_response_server(ip, port, move |payload, _| {
        let mut response = Vec::with_capacity(payload.len() + suffix.len());
        response.extend_from_slice(payload);
        response.extend_from_slice(&suffix);
        response
    })
    .await
}

pub async fn start_udp_response_server<F>(
    ip: &str,
    port: u16,
    response: F,
) -> std::io::Result<TestServer>
where
    F: Fn(&[u8], SocketAddr) -> Vec<u8> + Send + 'static,
{
    let socket = UdpSocket::bind(socket_addr(ip, port)?).await?;
    let address = socket.local_addr()?;
    let task = tokio::spawn(async move {
        let mut buffer = vec![0; 65_536];
        while let Ok((length, peer)) = socket.recv_from(&mut buffer).await {
            let response = response(&buffer[..length], peer);
            if let Err(error) = socket.send_to(&response, peer).await {
                eprintln!("[TEST_SERVER] UDP response send failed: {error}");
                break;
            }
        }
    });
    Ok(TestServer::new(task, address))
}

pub async fn start_udp_asymmetric_echo_server(
    primary_ip: &str,
    primary_port: u16,
    response_ip: &str,
    response_port: u16,
    suffix: &[u8],
) -> std::io::Result<(TestServer, SocketAddr)> {
    let primary = UdpSocket::bind(socket_addr(primary_ip, primary_port)?).await?;
    let response = UdpSocket::bind(socket_addr(response_ip, response_port)?).await?;
    let primary_address = primary.local_addr()?;
    let response_address = response.local_addr()?;
    let suffix = suffix.to_vec();
    let task = tokio::spawn(serve_asymmetric(
        primary,
        response,
        primary_address,
        response_address,
        suffix,
    ));
    Ok((TestServer::new(task, primary_address), response_address))
}

pub async fn start_tcp_eof_echo_server(ip: &str, port: u16) -> std::io::Result<TestServer> {
    let addr = socket_addr(ip, port)?;
    let listener = TcpListener::bind(addr).await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(serve_tcp(listener, "TCP echo", echo_eof));
    Ok(TestServer::new(task, address))
}

async fn echo_stream(
    mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
) -> std::io::Result<()> {
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let length = stream.read(&mut buffer).await?;
        if length == 0 {
            return Ok(());
        }
        stream.write_all(&buffer[..length]).await?;
        stream.flush().await?;
    }
}

pub async fn start_tcp_stream_echo_server(ip: &str, port: u16) -> std::io::Result<TestServer> {
    let listener = TcpListener::bind(socket_addr(ip, port)?).await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(serve_tcp(listener, "TCP echo", echo_stream));
    Ok(TestServer::new(task, address))
}

/// TLS version to use for HTTPS server
#[derive(Clone, Copy)]
pub enum TlsVersion {
    /// TLS 1.2 only
    Tls12Only,
    /// TLS 1.3 only
    Tls13Only,
}

#[path = "test_servers/requests.rs"]
mod requests;
use requests::handle_request;
/// Start a local HTTP server on the specified IP and port
///
/// Returns an owning guard that stops the server when dropped.
pub async fn start_local_http_server(ip: &str, port: u16) -> std::io::Result<TestServer> {
    let addr = socket_addr(ip, port)?;
    let listener = TcpListener::bind(addr).await?;
    let address = listener.local_addr()?;
    eprintln!("[TEST_SERVER] HTTP server listening on {}", address);

    let task = tokio::spawn(serve_tcp(listener, "", serve_http));

    Ok(TestServer::new(task, address))
}

/// Create TLS server config with specific version support
fn create_tls_config(
    cert_path: &Path,
    key_path: &Path,
    tls_version: TlsVersion,
) -> std::io::Result<Arc<ServerConfig>> {
    let certs = load_certs(cert_path)?;
    let key = load_key(key_path)?;

    // Create server config based on TLS version
    let config = match tls_version {
        TlsVersion::Tls12Only => {
            ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS12])
                .with_no_client_auth()
                .with_single_cert(certs, key.into())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        }
        TlsVersion::Tls13Only => {
            ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
                .with_no_client_auth()
                .with_single_cert(certs, key.into())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?
        }
    };

    Ok(Arc::new(config))
}

fn load_certs(cert_path: &std::path::Path) -> std::io::Result<Vec<CertificateDer<'static>>> {
    // Load certificate
    let cert_file = File::open(cert_path)?;
    let certs: Vec<_> = CertificateDer::pem_reader_iter(cert_file)
        .collect::<Result<_, _>>()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(certs)
}

fn load_key(key_path: &std::path::Path) -> std::io::Result<PrivatePkcs8KeyDer<'static>> {
    // Load private key
    let key_file = File::open(key_path)?;
    let keys = PrivatePkcs8KeyDer::pem_reader_iter(key_file)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;

    let key = keys
        .into_iter()
        .next()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "no private key"))?;
    Ok(key)
}

/// Start a local HTTPS server on the specified IP and port with specific TLS version
///
/// Returns an owning guard that stops the server when dropped.
///
/// # Arguments
/// * `ip` - IP address to bind to
/// * `port` - Port to bind to
/// * `cert_path` - Path to TLS certificate (can be self-signed)
/// * `key_path` - Path to TLS private key
/// * `tls_version` - TLS version to use (1.2 or 1.3)
///
pub async fn start_local_https_server(
    ip: &str,
    port: u16,
    cert_path: &Path,
    key_path: &Path,
    tls_version: TlsVersion,
) -> std::io::Result<TestServer> {
    let addr = socket_addr(ip, port)?;
    let listener = TcpListener::bind(addr).await?;
    let address = listener.local_addr()?;

    let tls_config = create_tls_config(cert_path, key_path, tls_version)?;
    let tls_acceptor = TlsAcceptor::from(tls_config);
    log_https_address(tls_version, address);

    let task = tokio::spawn(serve_tcp(listener, "", move |stream| {
        serve_https(stream, tls_acceptor.clone())
    }));

    Ok(TestServer::new(task, address))
}

fn log_https_address(tls_version: TlsVersion, address: std::net::SocketAddr) {
    let version_str = match tls_version {
        TlsVersion::Tls12Only => "TLS 1.2",
        TlsVersion::Tls13Only => "TLS 1.3",
    };
    eprintln!(
        "[TEST_SERVER] HTTPS ({}) server listening on {}",
        version_str, address
    );
}

pub async fn start_tls_stream_echo_server(
    ip: &str,
    port: u16,
    cert_path: &Path,
    key_path: &Path,
    tls_version: TlsVersion,
) -> std::io::Result<TestServer> {
    let listener = TcpListener::bind(socket_addr(ip, port)?).await?;
    let address = listener.local_addr()?;
    let acceptor = TlsAcceptor::from(create_tls_config(cert_path, key_path, tls_version)?);
    let task = tokio::spawn(serve_tcp(listener, "TLS echo", move |stream| {
        serve_tls_echo(stream, acceptor.clone())
    }));
    Ok(TestServer::new(task, address))
}

pub fn reality_tls_template_config() -> std::io::Result<Arc<ServerConfig>> {
    use rustls::crypto::aws_lc_rs::{cipher_suite, kx_group};

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
        .map_err(std::io::Error::other)?;
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites = vec![cipher_suite::TLS13_AES_128_GCM_SHA256];
    provider.kx_groups = vec![kx_group::X25519];
    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(std::io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.cert.der().clone()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()).into(),
        )
        .map_err(std::io::Error::other)?;
    Ok(Arc::new(config))
}

fn template_server_flight(
    connection: &mut rustls::ServerConnection,
    mut client_hello: &[u8],
) -> std::io::Result<Vec<u8>> {
    while !client_hello.is_empty() {
        connection.read_tls(&mut client_hello)?;
        connection
            .process_new_packets()
            .map_err(std::io::Error::other)?;
    }
    let mut wire = Vec::new();
    connection.write_tls(&mut wire)?;
    Ok(wire)
}

async fn serve_reality_tls_template(
    stream: &mut tokio::net::TcpStream,
    config: Arc<ServerConfig>,
) -> std::io::Result<()> {
    let mut header = [0; 5];
    stream.read_exact(&mut header).await?;
    let payload_len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let mut client_hello = header.to_vec();
    client_hello.resize(5 + payload_len, 0);
    stream.read_exact(&mut client_hello[5..]).await?;
    let wire = prepare_flight(config, &client_hello)?;
    // Split the optional seventh record after three header bytes.
    let split = wire.len() - 61;
    stream.write_all(&wire[..split]).await?;
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    stream.write_all(&wire[split..]).await?;
    tokio::io::copy(stream, &mut tokio::io::sink()).await?;
    Ok(())
}

fn prepare_flight(config: Arc<ServerConfig>, client_hello: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut target =
        rustls::ServerConnection::new(config.clone()).map_err(std::io::Error::other)?;
    let wire = template_server_flight(&mut target, client_hello)?;
    let server_hello_len = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
    let prepared = rustls::reality::PreparedServerHello::new(
        &client_hello[5..],
        &wire[5..5 + server_hello_len],
        config.crypto_provider(),
    )
    .map_err(std::io::Error::other)?;
    // Uses minimal empty EncryptedExtensions and enough space for the REALITY certificate.
    let plan = rustls::reality::FlightPlan::new(&[28, 4096, 128, 96], Some(64))
        .map_err(std::io::Error::other)?;
    let mut target = rustls::ServerConnection::new_reality(config, prepared.with_flight_plan(plan))
        .map_err(std::io::Error::other)?;
    let wire = template_server_flight(&mut target, client_hello)?;
    Ok(wire)
}

pub async fn start_reality_tls_template() -> std::io::Result<TestServer> {
    let config = reality_tls_template_config()?;
    let listener = TcpListener::bind("0.0.0.0:0").await?;
    let address = listener.local_addr()?;
    let task = tokio::spawn(serve_tcp(listener, "TLS template", move |stream| {
        serve_template(stream, config.clone())
    }));
    Ok(TestServer::new(task, address))
}

// Re-export certificate generation from certs module
pub use super::certs::generate_test_cert_files as generate_test_cert;

async fn echo_eof(mut stream: tokio::net::TcpStream) -> std::io::Result<()> {
    let mut payload = Vec::new();
    stream.read_to_end(&mut payload).await?;
    payload.extend_from_slice(b" [ECHO]");
    stream.write_all(&payload).await
}

async fn serve_http(tcp: tokio::net::TcpStream) -> std::io::Result<()> {
    let io = TokioIo::new(tcp);
    if let Err(error) = http1::Builder::new()
        .half_close(true)
        .timer(TokioTimer::new())
        .serve_connection(io, service_fn(handle_request))
        .await
    {
        eprintln!("[TEST_SERVER] Error serving connection: {:?}", error);
    }
    Ok(())
}

async fn serve_https(
    stream: tokio::net::TcpStream,
    tls_acceptor: TlsAcceptor,
) -> std::io::Result<()> {
    let tls_stream = match tls_acceptor.accept(stream).await {
        Ok(stream) => stream,
        Err(error) => {
            eprintln!("[TEST_SERVER] TLS accept error: {}", error);
            return Ok(());
        }
    };
    let io = TokioIo::new(tls_stream);
    if let Err(error) = http1::Builder::new()
        .timer(TokioTimer::new())
        .serve_connection(io, service_fn(handle_request))
        .await
    {
        eprintln!("[TEST_SERVER] Connection error: {}", error);
    }
    Ok(())
}

async fn serve_tls_echo(
    stream: tokio::net::TcpStream,
    acceptor: TlsAcceptor,
) -> std::io::Result<()> {
    let stream = acceptor.accept(stream).await?;
    echo_stream(stream).await
}

async fn serve_template(
    mut stream: tokio::net::TcpStream,
    config: Arc<ServerConfig>,
) -> std::io::Result<()> {
    if let Err(error) = serve_reality_tls_template(&mut stream, config).await {
        eprintln!("[TEST_SERVER] TLS template: {error}");
    }
    Ok(())
}

async fn serve_tcp<F, T>(listener: TcpListener, label: &str, serve: F)
where
    F: Fn(tokio::net::TcpStream) -> T,
    T: Future<Output = std::io::Result<()>> + Send + 'static,
{
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _accepted = listener.accept() => match _accepted {
                Ok((stream, _)) => { connections.spawn(serve(stream)); }
                Err(error) => {
                    log_accept_error(label, error);
                    break;
                }
            },
            _result = connections.join_next(), if !connections.is_empty() => {
                log_connection(label, _result);
            }
        }
    }
}
fn log_accept_error(label: &str, error: std::io::Error) {
    if label.is_empty() {
        eprintln!("[TEST_SERVER] Accept error: {}", error);
    } else {
        eprintln!("[TEST_SERVER] {label} accept failed: {error}");
    }
}

type ConnectionResult = Result<std::io::Result<()>, tokio::task::JoinError>;
fn log_connection(label: &str, result: Option<ConnectionResult>) {
    match result {
        Some(Ok(Err(error))) => eprintln!("[TEST_SERVER] {label} connection failed: {error}"),
        Some(Err(error)) if label.is_empty() => {
            eprintln!("[TEST_SERVER] Connection task failed: {}", error)
        }
        Some(Err(error)) => eprintln!("[TEST_SERVER] {label} task failed: {error}"),
        Some(Ok(Ok(()))) | None => {}
    }
}

#[path = "test_servers/udp.rs"]
mod udp;
use udp::*;

// Test Functions for Local HTTP/HTTPS Servers

#[cfg(test)]
#[path = "test_servers/tests.rs"]
mod tests;
