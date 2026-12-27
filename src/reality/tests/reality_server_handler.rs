use super::*;
use crate::crypto::TlsConnection;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

struct TargetReads {
    chunks: std::collections::VecDeque<Bytes>,
    reads: usize,
}

impl AsyncRead for TargetReads {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let Some(chunk) = self.chunks.pop_front() else {
            // An open, idle target must not make collection wait for an unseen seventh record.
            return Poll::Pending;
        };
        assert!(chunk.len() <= buffer.remaining());
        buffer.put_slice(&chunk);
        self.reads += 1;
        Poll::Ready(Ok(()))
    }
}

#[path = "server_cases.rs"]
mod cases;
#[path = "server_handoff.rs"]
mod handoff;
use crate::client_proxy_chain::InitialHopEntry;
use crate::port_forward_handler::PortForwardServerHandler;
use crate::reality::CipherSuite;
use crate::reality::reality_hello::RealityGroup;
use crate::reality::tests::reality_fixtures::{
    configs, separate_target_records, write_record_header,
};
use crate::resources::ResourceScope;
use crate::tcp::socket_connector_impl::SocketConnectorImpl;
use tokio::io::DuplexStream;
use tokio::net::TcpListener;
fn direct(resources: &Arc<ResourceScope>) -> ClientProxyChain {
    ClientProxyChain::new(
        vec![InitialHopEntry::Direct(Arc::new(
            SocketConnectorImpl::from_config(
                &crate::config::ResolvedClientConfig::default(),
                None,
                resources,
            )
            .unwrap(),
        ))],
        Vec::new(),
    )
}
fn forwarding_target(sc: RealityServerConfig, listener: &TcpListener) -> RealityServerTarget {
    let dest = destination(listener);
    let selector = Arc::new(ClientProxySelector::new(Vec::new()));
    RealityServerTarget {
        mldsa65_key: sc.mldsa65_key,
        private_key: sc.private_key,
        short_ids: sc.short_ids,
        dest: dest.clone(),
        max_time_diff: None,
        min_client_version: None,
        max_client_version: None,
        cipher_suites: sc.cipher_suites,
        effective_selector: selector.clone(),
        inner_protocol: InnerProtocol::Normal(Box::new(PortForwardServerHandler::new(
            vec![dest],
            selector,
        ))),
        dest_client_chain: direct(&crate::resources::test_support::new_scope(
            Default::default(),
        )),
    }
}

fn destination(listener: &TcpListener) -> NetLocation {
    NetLocation::new(
        crate::address::Address::Hostname("localhost".into()),
        listener.local_addr().unwrap().port(),
    )
}
async fn reply(listener: &TcpListener, hello: &[u8], response: &[u8]) -> tokio::net::TcpStream {
    let (mut socket, _) = listener.accept().await.unwrap();
    let mut forwarded = vec![0; hello.len()];
    socket.read_exact(&mut forwarded).await.unwrap();
    assert_eq!(forwarded, hello);
    socket.write_all(response).await.unwrap();
    socket
}
fn target_records(case: &str, hello: &[u8]) -> Vec<Bytes> {
    let mut records = if case == "combined-trailing" {
        crate::reality::default_target_records(&hello[44..76])
    } else {
        separate_target_records(
            RealityGroup::X25519MlKem768,
            CipherSuite::AES_128_GCM_SHA256,
            &hello[44..76],
        )
    };
    if matches!(case, "seven" | "split-seven") {
        let mut trailing = write_record_header(23, 59);
        trailing.resize(64, 0);
        records.push(trailing.into());
    }
    records
}
fn chunks(case: &str, records: &[Bytes], remaining: &[u8]) -> Vec<Bytes> {
    let mut wire = records.concat();
    wire.extend_from_slice(remaining);
    if case == "split-seven" {
        let split = wire.len() - 61;
        vec![
            Bytes::copy_from_slice(&wire[..split]),
            Bytes::copy_from_slice(&wire[split..]),
        ]
    } else {
        vec![Bytes::copy_from_slice(&wire)]
    }
}
async fn collect(
    case: &str,
    server_config: &RealityServerConfig,
    chunks: Vec<Bytes>,
) -> TargetFlight {
    let expected_reads = chunks.len();
    let mut target = TargetReads {
        chunks: chunks.into(),
        reads: 0,
    };
    let flight = tokio::time::timeout(
        Duration::from_secs(1),
        read_target_flight(&mut target, &server_config.dest, true),
    )
    .await
    .expect(case)
    .unwrap();
    assert_eq!(target.reads, expected_reads, "{case}");
    flight
}
fn finish(
    case: &str,
    server_config: RealityServerConfig,
    mut client: TlsConnection,
    hello: &[u8],
    flight: TargetFlight,
) {
    let mut server = server_config
        .authenticate_client_hello(hello)
        .unwrap()
        .into_connection(&flight.records)
        .unwrap();
    let mut wire = Vec::new();
    server.write_tls(&mut wire).unwrap();
    client.feed(&wire).unwrap();
    wire.clear();
    client.write_tls(&mut wire).unwrap();
    server.feed(&wire).unwrap();
    assert!(
        !client.is_handshaking() && !server.is_handshaking(),
        "{case}"
    );
}
#[tokio::test]
async fn target_collection_respects_observed_read_boundaries() {
    for case in ["six", "seven", "split-seven", "combined-trailing"] {
        let (client_config, server_config) = configs(CipherSuite::AES_128_GCM_SHA256);
        let mut client = client_config.create_connection().unwrap();
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        let records = target_records(case, &hello);
        let remaining: &[u8] = if case == "combined-trailing" {
            &[23, 3, 3]
        } else {
            &[]
        };
        let chunks = chunks(case, &records, remaining);
        let flight = collect(case, &server_config, chunks).await;
        assert_eq!(flight.records, records, "{case}");
        assert_eq!(flight.remaining.as_ref(), remaining, "{case}");
        assert_eq!(flight.usable, case != "combined-trailing", "{case}");
        if flight.usable {
            finish(case, server_config, client, &hello, flight);
        }
    }
}

#[test]
fn synthesis_failures_only_forward_explicit_incompatibilities() {
    assert_eq!(forward_unsupported(Ok(())).unwrap(), Some(()));
    assert_eq!(
        forward_unsupported::<()>(Err(io::ErrorKind::Unsupported.into())).unwrap(),
        None
    );
    for kind in [
        io::ErrorKind::InvalidData,
        io::ErrorKind::UnexpectedEof,
        io::ErrorKind::Other,
    ] {
        let error = io::Error::new(kind, "injected synthesis failure");
        let propagated = forward_unsupported::<()>(Err(error)).unwrap_err();
        assert_eq!(propagated.kind(), kind);
        assert_eq!(propagated.to_string(), "injected synthesis failure");
    }
}

#[tokio::test]
async fn incompatible_hellos_and_small_targets_forward_unchanged() {
    for case in [
        "small",
        "small-separate",
        "retry",
        "unsupported",
        "client-unknown-shares",
        "client-truncated-share",
        "client-bad-auth",
        "bad-late-record",
        "bad-ccs",
        "wrong-session",
        "unknown-extension",
        "combined-trailing",
    ] {
        cases::check(case).await;
    }
}
#[tokio::test]
async fn authenticated_non_vision_oversized_preread_returns_error_without_panicking() {
    handoff::oversized().await;
}
#[tokio::test]
async fn authenticated_vless_handoff_flushes_buffered_response() {
    handoff::handoff().await;
}

#[tokio::test]
async fn fallback_preread_backpressure_does_not_block_server_response() {
    let (client, mut client_peer) = tokio::io::duplex(64);
    let (dest, mut dest_peer) = tokio::io::duplex(64);
    let pending = vec![42; 128];
    let TcpServerSetupResult::Session(session) = start_forward_to_dest(
        Box::new(client),
        Box::new(dest),
        vec![Bytes::from_static(b"server")],
        Bytes::new(),
        Bytes::copy_from_slice(&pending),
    ) else {
        panic!("expected fallback session");
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(session, async {
            backpressure(&mut client_peer, &mut dest_peer, pending).await;
        });
    })
    .await
    .unwrap();
}

async fn backpressure(
    client_peer: &mut DuplexStream,
    dest_peer: &mut DuplexStream,
    pending: Vec<u8>,
) {
    let mut response = [0; 6];
    client_peer.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"server");
    let mut received = vec![0; pending.len()];
    dest_peer.read_exact(&mut received).await.unwrap();
    assert_eq!(received, pending);
    client_peer.shutdown().await.unwrap();
    dest_peer.shutdown().await.unwrap();
}

#[tokio::test]
async fn fallback_preserves_preread_client_bytes() {
    let (client, mut client_peer) = tokio::io::duplex(64);
    let (dest, mut dest_peer) = tokio::io::duplex(64);
    let TcpServerSetupResult::Session(session) = start_forward_to_dest(
        Box::new(client),
        Box::new(dest),
        vec![Bytes::from_static(b"server")],
        Bytes::from_static(b"-tail"),
        Bytes::from_static(b"client"),
    ) else {
        panic!("expected fallback session");
    };
    tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(session, async {
            live_bytes(&mut client_peer, &mut dest_peer).await;
        });
    })
    .await
    .unwrap();
}

async fn live_bytes(client_peer: &mut DuplexStream, dest_peer: &mut DuplexStream) {
    client_peer.write_all(b"-live").await.unwrap();
    client_peer.shutdown().await.unwrap();
    let mut received = [0; 11];
    dest_peer.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"client-live");
    dest_peer.write_all(b"-reply").await.unwrap();
    dest_peer.shutdown().await.unwrap();
    let mut response = Vec::new();
    client_peer.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"server-tail-reply");
}

enum Failure {
    None,
    Write,
    Flush,
}
struct StalledShutdown {
    failure: Failure,
    _marker: Arc<()>,
}

impl AsyncRead for StalledShutdown {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for StalledShutdown {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if matches!(self.failure, Failure::Write) {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        } else {
            Poll::Ready(Ok(bytes.len()))
        }
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.failure, Failure::Flush) {
            Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()))
        } else {
            Poll::Ready(Ok(()))
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl crate::async_stream::AsyncPing for StalledShutdown {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for StalledShutdown {}

#[tokio::test(start_paused = true)]
async fn fallback_cleanup_is_bounded_after_copy_and_early_errors() {
    let bytes = Bytes::from_static(b"handshake");
    let cases = [
        (Failure::None, vec![], Bytes::new(), 10),
        (Failure::Write, vec![bytes.clone()], Bytes::new(), 5),
        (Failure::Flush, vec![bytes.clone()], Bytes::new(), 5),
        (Failure::Write, vec![], bytes, 5),
    ];
    for (failure, records, remaining, seconds) in cases {
        cleanup(failure, records, remaining, seconds).await;
    }
}
async fn cleanup(failure: Failure, records: Vec<Bytes>, remaining: Bytes, seconds: u64) {
    let marker = Arc::new(());
    let client = stalled(&marker, failure);
    let dest = stalled(&marker, Failure::None);
    let TcpServerSetupResult::Session(session) =
        start_forward_to_dest(client, dest, records, remaining, Bytes::new())
    else {
        panic!("fallback must remain owned by its caller")
    };
    let started = tokio::time::Instant::now();
    tokio::time::timeout(std::time::Duration::from_secs(11), session)
        .await
        .expect("fallback cleanup retained the streams indefinitely");
    assert_eq!(started.elapsed(), std::time::Duration::from_secs(seconds));
    assert_eq!(Arc::strong_count(&marker), 1);
}
fn stalled(marker: &Arc<()>, failure: Failure) -> Stream {
    Box::new(StalledShutdown {
        failure,
        _marker: marker.clone(),
    })
}
