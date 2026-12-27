use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use blazecore_domain::anti_dpi::{Strategy, TcpProtocol};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::ProbePlan;
use crate::anti_dpi::TcpPrefix;
use crate::async_stream::{AsyncPing, AsyncStream};
use crate::control::probes::{BodySampling, HttpVersion, request_handshaken_http_sample};
use crate::crypto::{CryptoTlsStream, TlsConnection, TlsReadMode};
use crate::sniff::StreamProbe;
use crate::tcp::tcp_handler::TcpClientSetupResult;

const MAX_READ_BYTES: usize = 128 * 1024;
const MAX_WRITE_BYTES: usize = 64 * 1024;

pub(super) async fn request(
    plan: &ProbePlan,
    strategy: Strategy,
    dial: impl Future<Output = io::Result<TcpClientSetupResult>>,
) -> io::Result<()> {
    let (session, hello) = client_hello(plan)?;
    let mut stream = connect(dial, strategy, hello).await?;
    stream.flush().await.map_err(client_hello_write_error)?;
    let tls = CryptoTlsStream::handshake(
        stream,
        TlsConnection::new(session),
        TlsReadMode::Stream,
        &[],
    )
    .await
    .map_err(upstream_handshake_error)?;
    sample(plan, Box::new(tls)).await
}

fn client_hello(plan: &ProbePlan) -> io::Result<(rustls::ClientConnection, Vec<u8>)> {
    let host = plan.url.host_str().expect("validated HTTPS authority");
    let server = rustls::pki_types::ServerName::try_from(
        host.trim_matches(['[', ']'])
            .trim_end_matches('.')
            .to_owned(),
    )
    .map_err(io::Error::other)?;
    let mut session =
        rustls::ClientConnection::new(plan.tls.clone(), server).map_err(io::Error::other)?;
    let mut hello = Vec::new();
    while session.wants_write() {
        if session.write_tls(&mut hello)? == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
    }
    Ok((session, hello))
}

async fn sample(plan: &ProbePlan, stream: Box<dyn AsyncStream>) -> io::Result<()> {
    let response = request_handshaken_http_sample(
        stream,
        &plan.url,
        HttpVersion::Http1,
        BodySampling::FirstChunk,
        |_| {},
    )
    .await?;
    if !(200..300).contains(&response.status) || !response.body_bytes.is_some_and(|count| count > 0)
    {
        return Err(super::incompatible(
            "HTTPS probe requires a 2xx response with a body",
        ));
    }
    Ok(())
}

async fn connect(
    dial: impl Future<Output = io::Result<TcpClientSetupResult>>,
    strategy: Strategy,
    hello: Vec<u8>,
) -> io::Result<Box<dyn AsyncStream>> {
    let (hello, prepared) = prepare(strategy, hello).await?;
    let budget = limited(dial.await?)?;
    let mut stream = crate::anti_dpi::wrap_tcp(Box::new(budget), strategy, prepared, None);
    stream
        .write_all(&hello)
        .await
        .map_err(client_hello_write_error)?;
    Ok(stream)
}

async fn prepare(
    strategy: Strategy,
    hello: Vec<u8>,
) -> io::Result<(Vec<u8>, crate::anti_dpi::PreparedSplits)> {
    let result = StreamProbe::from_prefix(hello)
        .finish(&mut tokio::io::empty(), Duration::ZERO)
        .await?;
    let validated = result.validated_tls().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "could not inspect HTTPS probe ClientHello",
        )
    })?;
    let mut hello = result.prefix;
    let prepared = prepare_splits(strategy, &mut hello, validated)?;
    Ok((hello, prepared))
}

fn prepare_splits(
    strategy: Strategy,
    hello: &mut Vec<u8>,
    validated: crate::sniff::ValidatedTls,
) -> io::Result<crate::anti_dpi::PreparedSplits> {
    crate::anti_dpi::prepare_auto_tcp(
        strategy,
        TcpPrefix {
            bytes: hello,
            http_head_fields: None,
            tls: Some(validated),
            protocol: Some(TcpProtocol::Tls),
        },
    )
    .map_err(candidate_error)
}

fn candidate_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::Unsupported {
        io::Error::new(
            io::ErrorKind::Unsupported,
            super::IncompatibleCandidate::BeforeDial,
        )
    } else {
        error
    }
}

fn limited(setup: TcpClientSetupResult) -> io::Result<BudgetStream> {
    if setup
        .early_data
        .as_ref()
        .is_some_and(|data| !data.is_empty())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsolicited HTTPS probe data",
        ));
    }
    Ok(BudgetStream {
        inner: setup.client_stream,
        read: MAX_READ_BYTES,
        write: MAX_WRITE_BYTES,
    })
}

fn client_hello_write_error(error: io::Error) -> io::Error {
    // A peer can close after a record header, before the rest of ClientHello is written.
    if error.kind() == io::ErrorKind::BrokenPipe {
        return super::incompatible("upstream closed during the TLS probe ClientHello");
    }
    upstream_handshake_error(error)
}

fn upstream_handshake_error(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::ConnectionAborted {
        return super::incompatible("upstream aborted the TLS probe handshake");
    }
    error
}

struct BudgetStream {
    inner: Box<dyn AsyncStream>,
    read: usize,
    write: usize,
}

impl AsyncRead for BudgetStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read == 0 {
            return Poll::Ready(Err(byte_limit()));
        }
        let mut bytes = [0; 8192];
        let capacity = output.remaining().min(self.read).min(bytes.len());
        let mut input = ReadBuf::new(&mut bytes[..capacity]);
        ready!(Pin::new(&mut self.inner).poll_read(cx, &mut input))?;
        output.put_slice(input.filled());
        self.read -= input.filled().len();
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for BudgetStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write == 0 {
            return Poll::Ready(Err(byte_limit()));
        }
        let count = self.write.min(bytes.len());
        let sent = ready!(Pin::new(&mut self.inner).poll_write(cx, &bytes[..count]))?;
        self.write -= sent;
        Poll::Ready(Ok(sent))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncPing for BudgetStream {
    fn supports_ping(&self) -> bool {
        false
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for BudgetStream {}

fn byte_limit() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "HTTPS probe exceeded its byte limit",
    )
}

#[test]
fn tls_authentication_and_local_stream_errors_stop_selection() {
    let invalid_certificate =
        rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer);
    for error in [
        crate::crypto::tls_error(invalid_certificate),
        io::ErrorKind::BrokenPipe.into(),
        io::ErrorKind::Interrupted.into(),
    ] {
        let kind = error.kind();
        let error = upstream_handshake_error(error);
        assert_eq!(error.kind(), kind);
        assert!(!super::is_exhaustible(&error));
    }
}
