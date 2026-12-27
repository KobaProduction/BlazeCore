use std::io::{self, Write};
use std::path::Path;
use std::{future::Future, net::SocketAddr, time::Duration};

use crate::anti_dpi_probe::{
    AttemptTimeout, DiscordDiscoveryProbeRequest, DiscordDiscoveryReport,
    DiscordGatewayProbeRequest, DiscordGatewayReport, HttpByteRange, ProbeRequest, Report,
    SingleDiscordDiscoveryProbeRequest, SingleDiscordDiscoveryReport,
    SingleDiscordGatewayProbeRequest, SingleDiscordGatewayReport, SingleProbeReport,
    SingleProbeRequest, Transport, http_body_sampling,
};

#[derive(Debug, serde::Serialize)]
#[serde(untagged)]
enum ProbeReport {
    Http(Report),
    DiscordDiscovery(DiscordDiscoveryReport),
    DiscordGateway(DiscordGatewayReport),
    SingleHttp(SingleProbeReport),
    SingleDiscordDiscovery(SingleDiscordDiscoveryReport),
    SingleDiscordGateway(SingleDiscordGatewayReport),
}

impl ProbeReport {
    fn reachable(&self) -> bool {
        match self {
            Self::Http(report) => report.baseline.reachable() || report.strategy.reachable(),
            Self::DiscordDiscovery(report) => {
                report.baseline.reachable || report.strategy.reachable
            }
            Self::DiscordGateway(report) => report.baseline.reachable || report.strategy.reachable,
            Self::SingleHttp(report) => report.sample.reachable(),
            Self::SingleDiscordDiscovery(report) => report.sample.reachable,
            Self::SingleDiscordGateway(report) => report.sample.reachable,
        }
    }
}

pub(super) fn command(args: &[String], dry_run: bool) -> Option<i32> {
    let (command, args) = args.split_first()?;
    if command != "probe-anti-dpi" {
        return None;
    }
    let result = if dry_run {
        Err(invalid("--dry-run can only validate a configuration"))
    } else {
        run(args)
    };
    Some(write_result(
        result,
        io::stdout().lock(),
        io::stderr().lock(),
    ))
}

fn write_result(
    result: io::Result<Option<ProbeReport>>,
    mut stdout: impl Write,
    mut stderr: impl Write,
) -> i32 {
    let (status, diagnostic) = match result {
        Ok(Some(report)) => {
            let written = serde_json::to_writer(&mut stdout, &report)
                .map_err(io::Error::other)
                .and_then(|()| writeln!(stdout))
                .and_then(|()| stdout.flush());
            if written.is_ok() {
                return i32::from(!report.reachable());
            }
            (2, "could not write report".to_owned())
        }
        Ok(None) => (130, "interrupted".to_owned()),
        Err(error) => (2, error.to_string()),
    };
    let _ = writeln!(stderr, "Anti-DPI probe: {diagnostic}").and_then(|()| stderr.flush());
    status
}

fn run(args: &[String]) -> io::Result<Option<ProbeReport>> {
    let (options, args) = options(args)?;
    validate_mode(&options)?;
    match options.mode {
        ProbeMode::Http => run_http(args, options),
        ProbeMode::DiscordDiscovery => run_discord_discovery(args, options),
        ProbeMode::DiscordGateway => run_discord_gateway(args, options),
    }
}
fn validate_mode(options: &ProbeOptions<'_>) -> io::Result<()> {
    if options.mode != ProbeMode::Http {
        if options.range.is_some() {
            return Err(invalid("--range is only valid for HTTP GET probes"));
        }
        if options.expected_body_prefix.is_some() {
            return Err(invalid(
                "--expect-body-prefix is only valid for HTTP GET probes",
            ));
        }
        if options.transport != Transport::Https || options.get_body {
            return Err(invalid(
                "--http2, --http3 and --get are only valid for HTTP probes",
            ));
        }
    }
    Ok(())
}

fn run_discord_discovery(
    args: &[String],
    options: ProbeOptions<'_>,
) -> io::Result<Option<ProbeReport>> {
    let Discovery {
        target,
        ssrc,
        routes,
    } = parse_discovery(args, options.single)?;
    match routes {
        [socks] => discover(target, ssrc, socks, options),
        [baseline, strategy] => compare_discovery(target, ssrc, baseline, strategy, options),
        _ => unreachable!("Discord Discovery arity was validated"),
    }
}
struct Discovery<'a> {
    target: SocketAddr,
    ssrc: u32,
    routes: &'a [String],
}
fn parse_discovery(args: &[String], single: bool) -> io::Result<Discovery<'_>> {
    let [target, ssrc, routes @ ..] = args else {
        return Err(discovery_usage(single));
    };
    if routes.len() != if single { 1 } else { 2 } {
        return Err(discovery_usage(single));
    }
    let target = target.parse().map_err(|_| {
        invalid("expected a literal unicast Discord Discovery address and nonzero port")
    })?;
    let ssrc = ssrc
        .parse()
        .map_err(|_| invalid("expected an unsigned 32-bit decimal SSRC"))?;
    Ok(Discovery {
        target,
        ssrc,
        routes,
    })
}
fn discovery_usage(single: bool) -> io::Error {
    if single {
        invalid(
            "expected --single [--timeout-ms <ms>] --discord-discovery <ip:port> <ssrc> <socks>",
        )
    } else {
        invalid(
            "expected [--timeout-ms <ms>] --discord-discovery <ip:port> <ssrc> <baseline-socks> <strategy-socks>",
        )
    }
}
fn discover(
    target: SocketAddr,
    ssrc: u32,
    socks: &str,
    options: ProbeOptions<'_>,
) -> io::Result<Option<ProbeReport>> {
    let request = SingleDiscordDiscoveryProbeRequest {
        target,
        ssrc,
        socks: parse_listener(socks)?,
    };
    run_until_interrupt(async {
        request
            .probe(options.timeout)
            .await
            .map(ProbeReport::SingleDiscordDiscovery)
    })
}
fn compare_discovery(
    target: SocketAddr,
    ssrc: u32,
    baseline: &str,
    strategy: &str,
    options: ProbeOptions<'_>,
) -> io::Result<Option<ProbeReport>> {
    let request = DiscordDiscoveryProbeRequest {
        target,
        ssrc,
        baseline: parse_listener(baseline)?,
        strategy: parse_listener(strategy)?,
    };
    run_until_interrupt(async {
        request
            .compare(options.timeout)
            .await
            .map(ProbeReport::DiscordDiscovery)
    })
}

fn run_http(args: &[String], options: ProbeOptions<'_>) -> io::Result<Option<ProbeReport>> {
    let sampling = http_body_sampling(
        options.get_body,
        options.expected_body_prefix,
        options.range,
    )?;
    match (options.single, args) {
        (true, [target, socks, ca @ ..]) => single_http(target, socks, ca, options, sampling),
        (false, [target, baseline, strategy, ca @ ..]) => {
            compare_http(target, baseline, strategy, ca, options, sampling)
        }
        (true, _) => Err(invalid(
            "expected --single [--http2 | --http3] [--get [--expect-body-prefix <text>] [--range <start>-<end>]] [--timeout-ms <ms>] <https-url> <socks> [ca-pem]",
        )),
        (false, _) => Err(invalid(
            "expected [--http2 | --http3] [--get [--expect-body-prefix <text>] [--range <start>-<end>]] [--timeout-ms <ms>] <https-url> <baseline-socks> <strategy-socks> [ca-pem]",
        )),
    }
}
fn single_http(
    target: &str,
    socks: &str,
    ca: &[String],
    options: ProbeOptions<'_>,
    sampling: crate::control::probes::BodySampling<'_>,
) -> io::Result<Option<ProbeReport>> {
    let request = SingleProbeRequest {
        target,
        socks: parse_listener(socks)?,
        transport: options.transport,
        get_body: options.get_body,
        ca_pem: None,
    }
    .validate()?;
    let ca = read_ca(ca)?;
    run_until_interrupt(async {
        request
            .probe(ca.as_deref(), options.timeout, sampling)
            .await
            .map(ProbeReport::SingleHttp)
    })
}
fn compare_http(
    target: &str,
    baseline: &str,
    strategy: &str,
    ca: &[String],
    options: ProbeOptions<'_>,
    sampling: crate::control::probes::BodySampling<'_>,
) -> io::Result<Option<ProbeReport>> {
    let request = ProbeRequest {
        target,
        baseline: parse_listener(baseline)?,
        strategy: parse_listener(strategy)?,
        transport: options.transport,
        get_body: options.get_body,
        ca_pem: None,
    }
    .validate()?;
    let ca = read_ca(ca)?;
    run_until_interrupt(async {
        request
            .compare(ca.as_deref(), options.timeout, sampling)
            .await
            .map(ProbeReport::Http)
    })
}

fn run_discord_gateway(
    args: &[String],
    options: ProbeOptions<'_>,
) -> io::Result<Option<ProbeReport>> {
    match (options.single, args) {
        (true, [target, socks, ca @ ..]) => single_gateway(target, socks, ca, options),
        (false, [target, baseline, strategy, ca @ ..]) => {
            compare_gateway(target, baseline, strategy, ca, options)
        }
        (true, _) => Err(invalid(
            "expected --discord-gateway --single [--timeout-ms <ms>] <wss-url> <socks> [ca-pem]",
        )),
        (false, _) => Err(invalid(
            "expected --discord-gateway [--timeout-ms <ms>] <wss-url> <baseline-socks> <strategy-socks> [ca-pem]",
        )),
    }
}
fn single_gateway(
    target: &str,
    socks: &str,
    ca: &[String],
    options: ProbeOptions<'_>,
) -> io::Result<Option<ProbeReport>> {
    let request = SingleDiscordGatewayProbeRequest {
        target,
        socks: parse_listener(socks)?,
        ca_pem: None,
    }
    .validate()?;
    let ca = read_ca(ca)?;
    run_until_interrupt(async {
        request
            .probe(ca.as_deref(), options.timeout)
            .await
            .map(ProbeReport::SingleDiscordGateway)
    })
}
fn compare_gateway(
    target: &str,
    baseline: &str,
    strategy: &str,
    ca: &[String],
    options: ProbeOptions<'_>,
) -> io::Result<Option<ProbeReport>> {
    let request = DiscordGatewayProbeRequest {
        target,
        baseline: parse_listener(baseline)?,
        strategy: parse_listener(strategy)?,
        ca_pem: None,
    }
    .validate()?;
    let ca = read_ca(ca)?;
    run_until_interrupt(async {
        request
            .compare(ca.as_deref(), options.timeout)
            .await
            .map(ProbeReport::DiscordGateway)
    })
}

fn read_ca(paths: &[String]) -> io::Result<Option<Vec<u8>>> {
    match paths {
        [] => Ok(None),
        [path] => crate::config::read_pem_bytes(Path::new(path))
            .map(Some)
            .map_err(|error| {
                io::Error::new(error.kind(), format!("could not read CA PEM: {error}"))
            }),
        _ => Err(invalid("expected at most one CA PEM path")),
    }
}

fn run_until_interrupt<T>(probe: impl Future<Output = io::Result<T>>) -> io::Result<Option<T>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        tokio::select! {
            biased;
            // Install the signal listener before polling the probe's first connection.
            _signal = tokio::signal::ctrl_c() => _signal.map(|()| None),
            _result = probe => _result.map(Some),
        }
    })
}

struct ProbeOptions<'a> {
    transport: Transport,
    get_body: bool,
    mode: ProbeMode,
    single: bool,
    timeout: AttemptTimeout,
    expected_body_prefix: Option<&'a [u8]>,
    range: Option<HttpByteRange>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeMode {
    Http,
    DiscordDiscovery,
    DiscordGateway,
}

fn options(mut args: &[String]) -> io::Result<(ProbeOptions<'_>, &[String])> {
    let mut parsed = ProbeOptions::default();
    let mut timeout = None;
    while let Some((flag, rest)) = args.split_first() {
        match flag.as_str() {
            "--timeout-ms" if timeout.is_none() => {
                let (value, tail) = rest
                    .split_first()
                    .ok_or_else(|| invalid("--timeout-ms requires a decimal integer"))?;
                timeout = Some(parse_timeout(value)?);
                args = tail;
            }
            flag if flag.starts_with("--") => args = parsed.flag(flag, rest)?,
            _ => break,
        }
    }
    parsed.timeout = timeout.unwrap_or(AttemptTimeout::DEFAULT);
    Ok((parsed, args))
}
impl Default for ProbeOptions<'_> {
    fn default() -> Self {
        Self {
            transport: Transport::Https,
            get_body: false,
            mode: ProbeMode::Http,
            single: false,
            timeout: AttemptTimeout::DEFAULT,
            expected_body_prefix: None,
            range: None,
        }
    }
}
impl<'a> ProbeOptions<'a> {
    fn flag(&mut self, flag: &str, rest: &'a [String]) -> io::Result<&'a [String]> {
        match flag {
            "--http2" if matches!(self.transport, Transport::Https) => {
                self.transport = Transport::Http2
            }
            "--http3" if matches!(self.transport, Transport::Https) => {
                self.transport = Transport::Http3
            }
            "--get" if !self.get_body => self.get_body = true,
            "--single" if !self.single => self.single = true,
            _ => return self.mode_flag(flag, rest),
        }
        Ok(rest)
    }
    fn mode_flag(&mut self, flag: &str, rest: &'a [String]) -> io::Result<&'a [String]> {
        match flag {
            "--discord-discovery" => self.discord(ProbeMode::DiscordDiscovery)?,
            "--discord-gateway" => self.discord(ProbeMode::DiscordGateway)?,
            _ => return self.value_flag(flag, rest),
        }
        Ok(rest)
    }
    fn discord(&mut self, mode: ProbeMode) -> io::Result<()> {
        if self.mode != ProbeMode::Http {
            return Err(invalid("unknown or repeated probe option"));
        }
        self.mode = mode;
        Ok(())
    }
    fn value_flag(&mut self, flag: &str, rest: &'a [String]) -> io::Result<&'a [String]> {
        match flag {
            "--expect-body-prefix" if self.expected_body_prefix.is_none() => {
                let (value, positional_or_flag) = rest
                    .split_first()
                    .ok_or_else(|| invalid("--expect-body-prefix requires text"))?;
                self.expected_body_prefix = Some(value.as_bytes());
                Ok(positional_or_flag)
            }
            "--range" if self.range.is_none() => {
                let (value, positional_or_flag) = rest
                    .split_first()
                    .ok_or_else(|| invalid("--range requires start-end"))?;
                self.range = Some(value.parse()?);
                Ok(positional_or_flag)
            }
            _ => Err(invalid("unknown or repeated probe option")),
        }
    }
}

fn parse_timeout(value: &str) -> io::Result<AttemptTimeout> {
    let millis = value
        .parse::<u64>()
        .ok()
        .filter(|_| value.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or_else(|| invalid("--timeout-ms requires a decimal integer"))?;
    AttemptTimeout::new(Duration::from_millis(millis))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn parse_listener(value: &str) -> io::Result<SocketAddr> {
    value
        .parse()
        .map_err(|_| invalid("expected a literal loopback SOCKS address and nonzero port"))
}

#[cfg(test)]
mod tests;
