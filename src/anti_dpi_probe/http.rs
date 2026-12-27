use super::*;

/// Compare two local SOCKS5 routes for one target, baseline first.
///
/// Run inside a Tokio runtime with I/O and time enabled. Each attempt has five
/// seconds and reports its own outcome, even if the other attempt fails.
/// Invalid input or trust configuration is returned before connecting.
/// Drop the future to cancel the active attempt and skip any remaining one.
pub async fn compare(request: ProbeRequest<'_>) -> io::Result<Report> {
    compare_with_options(request, HttpProbeOptions::default()).await
}

/// Compare two local SOCKS5 routes with an independent timeout per attempt.
///
/// The timeout must be between 1 millisecond and 30 seconds, inclusive. The
/// baseline runs first. Dropping the future cancels the comparison.
pub async fn compare_with_timeout(
    request: ProbeRequest<'_>,
    timeout: Duration,
) -> io::Result<Report> {
    compare_with_options(
        request,
        HttpProbeOptions {
            timeout,
            ..HttpProbeOptions::default()
        },
    )
    .await
}

/// Compare two local SOCKS5 routes with an optional exact GET body prefix.
///
/// The baseline runs first. Invalid options are rejected before connecting.
pub async fn compare_with_options(
    request: ProbeRequest<'_>,
    options: HttpProbeOptions<'_>,
) -> io::Result<Report> {
    compare_http(request, options, None).await
}

/// Compare two local SOCKS5 routes using an exact inclusive HTTP GET byte range.
pub async fn compare_with_range(
    request: ProbeRequest<'_>,
    options: HttpProbeOptions<'_>,
    range: HttpByteRange,
) -> io::Result<Report> {
    compare_http(request, options, Some(range)).await
}

async fn compare_http(
    request: ProbeRequest<'_>,
    options: HttpProbeOptions<'_>,
    range: Option<HttpByteRange>,
) -> io::Result<Report> {
    let timeout = AttemptTimeout::new(options.timeout)?;
    let sampling = http_body_sampling(request.get_body, options.expected_body_prefix, range)?;
    request
        .validate()?
        .compare(request.ca_pem, timeout, sampling)
        .await
}

/// Probe one local SOCKS5 route with a five-second timeout.
///
/// Run inside a Tokio runtime with I/O and time enabled. Dropping the future
/// cancels the attempt.
pub async fn probe(request: SingleProbeRequest<'_>) -> io::Result<SingleProbeReport> {
    probe_with_options(request, HttpProbeOptions::default()).await
}

/// Probe one local SOCKS5 route with a timeout from 1 millisecond to 30 seconds.
pub async fn probe_with_timeout(
    request: SingleProbeRequest<'_>,
    timeout: Duration,
) -> io::Result<SingleProbeReport> {
    probe_with_options(
        request,
        HttpProbeOptions {
            timeout,
            ..HttpProbeOptions::default()
        },
    )
    .await
}

/// Probe one local SOCKS5 route with an optional exact GET body prefix.
pub async fn probe_with_options(
    request: SingleProbeRequest<'_>,
    options: HttpProbeOptions<'_>,
) -> io::Result<SingleProbeReport> {
    probe_http(request, options, None).await
}

/// Probe one local SOCKS5 route using an exact inclusive HTTP GET byte range.
pub async fn probe_with_range(
    request: SingleProbeRequest<'_>,
    options: HttpProbeOptions<'_>,
    range: HttpByteRange,
) -> io::Result<SingleProbeReport> {
    probe_http(request, options, Some(range)).await
}

async fn probe_http(
    request: SingleProbeRequest<'_>,
    options: HttpProbeOptions<'_>,
    range: Option<HttpByteRange>,
) -> io::Result<SingleProbeReport> {
    let timeout = AttemptTimeout::new(options.timeout)?;
    let sampling = http_body_sampling(request.get_body, options.expected_body_prefix, range)?;
    request
        .validate()?
        .probe(request.ca_pem, timeout, sampling)
        .await
}

impl ValidatedProbe {
    pub(crate) async fn compare(
        self,
        ca_pem: Option<&[u8]>,
        timeout: AttemptTimeout,
        sampling: BodySampling<'_>,
    ) -> io::Result<Report> {
        let config = probe_tls_config(ca_pem)?;
        Ok(Report {
            transport: self.http.transport,
            baseline: attempt(&self.http, self.baseline, &config, timeout, sampling).await,
            strategy: attempt(&self.http, self.strategy, &config, timeout, sampling).await,
        })
    }
}

impl ValidatedSingleProbe {
    pub(crate) async fn probe(
        self,
        ca_pem: Option<&[u8]>,
        timeout: AttemptTimeout,
        sampling: BodySampling<'_>,
    ) -> io::Result<SingleProbeReport> {
        let config = probe_tls_config(ca_pem)?;
        Ok(SingleProbeReport {
            transport: self.http.transport,
            sample: attempt(&self.http, self.socks, &config, timeout, sampling).await,
        })
    }
}

async fn attempt(
    request: &ValidatedHttpRequest,
    address: SocketAddr,
    tls: &rustls::ClientConfig,
    timeout: AttemptTimeout,
    sampling: BodySampling<'_>,
) -> Sample {
    let start = Instant::now();
    let mut progress = ProbeProgress {
        phase: Phase::SocksConnect,
        status: None,
        traffic: TrafficCounter::new(),
    };
    let attempt = exchange(request, address, tls, sampling, &mut progress);
    let outcome = run_attempt(attempt, timeout).await;
    let socks_traffic = progress.traffic.seal();
    let elapsed_ms = start.elapsed().as_millis() as u64;
    finish(progress, outcome, elapsed_ms, socks_traffic)
}
fn finish(
    progress: ProbeProgress,
    outcome: Result<HttpSample, AttemptFailure>,
    elapsed_ms: u64,
    socks_traffic: SocksTraffic,
) -> Sample {
    match outcome {
        Ok(sample) => Sample {
            status: Some(sample.status),
            elapsed_ms,
            error: None,
            failed_phase: None,
            failure_reason: None,
            body_bytes: sample.body_bytes,
            socks_traffic,
        },
        Err(failure) => Sample {
            status: progress.status,
            elapsed_ms,
            error: Some(failure.error.to_string()),
            failed_phase: Some(progress.phase),
            failure_reason: Some(failure.reason),
            body_bytes: None,
            socks_traffic,
        },
    }
}

async fn exchange(
    request: &ValidatedHttpRequest,
    address: SocketAddr,
    tls: &rustls::ClientConfig,
    sampling: BodySampling<'_>,
    progress: &mut ProbeProgress,
) -> io::Result<HttpSample> {
    match request.transport {
        Transport::Https | Transport::Http2 => {
            https_sample(address, request, tls, sampling, progress).await
        }
        Transport::Http3 => http3::sample(address, request, tls, sampling, progress).await,
    }
}
async fn https_sample(
    address: SocketAddr,
    request: &ValidatedHttpRequest,
    tls: &rustls::ClientConfig,
    sampling: BodySampling<'_>,
    progress: &mut ProbeProgress,
) -> io::Result<HttpSample> {
    let version = http_version(request.transport);
    let setup = open_socks_tcp(address, &request.target, &progress.traffic, || {
        progress.phase = Phase::SocksHandshake;
    })
    .await?;
    request_http_sample(
        setup,
        &request.url,
        version,
        sampling,
        || tls.clone(),
        |event| record_https(progress, event),
    )
    .await
}
fn record_https(progress: &mut ProbeProgress, event: HttpSampleEvent) {
    match event {
        HttpSampleEvent::TlsHandshake => progress.phase = Phase::TlsHandshake,
        HttpSampleEvent::Request => progress.phase = Phase::HttpHeaders,
        HttpSampleEvent::Response(status) => progress.status = Some(status),
        HttpSampleEvent::Body => progress.phase = Phase::HttpBody,
    }
}

fn http_version(transport: Transport) -> HttpVersion {
    if transport == Transport::Http2 {
        HttpVersion::Http2
    } else {
        HttpVersion::Http1
    }
}
