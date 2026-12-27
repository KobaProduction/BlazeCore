use super::*;
use blazecore_test_support::{
    curl::{CurlOptions, run_curl},
    test_servers::{TlsVersion, start_local_http_server, start_local_https_server},
};

async fn download(url: &str, proxy: Option<u16>) -> Duration {
    let mut options = CurlOptions::new()
        .insecure(true)
        .http_version("1.1")
        .discard_output(true)
        .fail_on_http_error(true)
        .timeout(180);
    if let Some(port) = proxy {
        options = options.proxy(format!("socks5h://127.0.0.1:{port}"));
    }
    let started = std::time::Instant::now();
    let output = run_curl(url, options).await.unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    started.elapsed()
}

#[tokio::test]
#[ignore = "sustained 2 GiB downloads; use release BlazeCore and pinned Xray on an idle host"]
async fn native_sustained_download_without_injected_latency() {
    timeout(Duration::from_secs(1200), sustained_downloads())
        .await
        .unwrap();
}

fn bulk_certificate(directory: &tempfile::TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_path = directory.path().join("cert.pem");
    let key_path = directory.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    (cert_path, key_path)
}
async fn sustained_downloads() {
    let directory = tempfile::Builder::new()
        .prefix("vless-bulk-")
        .tempdir_in(std::env::var_os("HOME").unwrap())
        .unwrap();
    let (cert_path, key_path) = bulk_certificate(&directory);
    for https in [false, true] {
        let target = if https {
            start_local_https_server("0.0.0.0", 0, &cert_path, &key_path, TlsVersion::Tls13Only)
                .await
                .unwrap()
        } else {
            start_local_http_server("0.0.0.0", 0).await.unwrap()
        };
        sustained_downloads_for_target(target.local_addr().port(), https).await;
    }
}

async fn sustained_downloads_for_target(port: u16, https: bool) {
    let scheme = if https { "https" } else { "http" };
    let base = format!("{scheme}://127.0.0.1:{port}");

    let url = format!("{base}/bytes/{BYTES}");
    let elapsed = download(&url, None).await;
    eprintln!(
        "direct {scheme} source calibration: {:.2} MiB/s",
        2048.0 / elapsed.as_secs_f64()
    );
    for mode in ["none", "native", "xorpub", "random"] {
        sustained_mode(mode, https, scheme, &base, &url).await;
    }
}

fn report(label: &str, mut samples: Vec<Duration>, bytes: usize, peer: &Peer) {
    samples.sort_unstable();
    let total: Duration = samples.iter().sum();
    let rss = peak_memory(peer);
    let stat =
        std::fs::read_to_string(format!("/proc/{}/stat", peer.process.id())).unwrap_or_default();
    let fields: Vec<_> = stat
        .rsplit_once(')')
        .map_or("", |(_, rest)| rest)
        .split_whitespace()
        .collect();
    eprintln!(
        "{label}: samples={} p50={:?} p95={:?} MiB/s={:.2} CPU ticks(user/system)={}/{} {rss}",
        samples.len(),
        samples[samples.len() / 2],
        samples[(samples.len() * 95 / 100).min(samples.len() - 1)],
        bytes as f64 * samples.len() as f64 / total.as_secs_f64() / 1048576.0,
        fields.get(11).unwrap_or(&"?"),
        fields.get(12).unwrap_or(&"?")
    );
}

fn peak_memory(peer: &Peer) -> String {
    let status =
        std::fs::read_to_string(format!("/proc/{}/status", peer.process.id())).unwrap_or_default();
    let rss = status
        .lines()
        .find(|line| line.starts_with("VmHWM:"))
        .unwrap_or("RSS unavailable");
    rss.to_owned()
}

#[tokio::test]
#[ignore = "local performance sampling; requires pinned Xray"]
async fn native_latency_throughput() {
    timeout(Duration::from_secs(600), native_samples())
        .await
        .unwrap();
}

async fn native_samples() {
    let (target, _, mut echo_task) = echo().await;
    for gap in [false, true] {
        for mode in ["native", "xorpub", "random"] {
            for resume in [false, true] {
                native_samples_for_case(SampleOptions { gap, resume }, mode, target).await;
            }
        }
    }
    echo_task.stop().await;
}

async fn native_samples_for_case(
    SampleOptions { gap, resume }: SampleOptions,
    mode: &str,
    target: u16,
) {
    let (encryption, decryption) = sample_keys(mode, SampleOptions { gap, resume });
    let (server_port, server) = start_server(Kind::Xray, &decryption, false).await;
    for kind in [Kind::BlazeCore, Kind::Xray] {
        let (client_port, client) = start_client(kind, server_port, &encryption, false).await;
        let (setup, bulk) = collect_samples(client_port, target).await;
        let label = format!("{kind:?} {mode} resume={resume} long_gap={gap}");
        report(&format!("{label} TTFB"), setup, 7, &client);
        report(&format!("{label} bulk"), bulk, 2 * 1048576, &client);
    }
    drop(server);
}

#[derive(Clone, Copy)]
struct SampleOptions {
    gap: bool,
    resume: bool,
}

async fn sustained_mode(mode: &str, https: bool, scheme: &str, base: &str, url: &str) {
    let (encryption, decryption) = mode_credentials(mode);
    let vision = https && mode != "none";
    let (server_port, server) = start_server(Kind::Xray, &decryption, vision).await;
    for kind in [Kind::BlazeCore, Kind::Xray] {
        let (client_port, client) = start_client(kind, server_port, &encryption, vision).await;
        download(&format!("{base}/bytes/65536"), Some(client_port)).await;
        let mut samples = Vec::new();
        for _ in 0..3 {
            samples.push(download(url, Some(client_port)).await);
        }
        report(
            &format!("sustained {kind:?} {mode} {scheme} vision={vision}"),
            samples,
            BYTES,
            &client,
        );
    }
    drop(server);
}

const BYTES: usize = 2 * 1024 * 1024 * 1024;

async fn collect_samples(client_port: u16, target: u16) -> (Vec<Duration>, Vec<Duration>) {
    exchange(client_port, target, b"warmup").await.unwrap();
    let mut setup = Vec::new();
    let mut bulk = Vec::new();
    for _ in 0..12 {
        let started = std::time::Instant::now();
        exchange(client_port, target, b"latency").await.unwrap();
        setup.push(started.elapsed());
        let started = std::time::Instant::now();
        exchange(client_port, target, &vec![42; 1048576])
            .await
            .unwrap();
        bulk.push(started.elapsed());
    }
    (setup, bulk)
}

fn sample_keys(mode: &str, SampleOptions { gap, resume }: SampleOptions) -> (String, String) {
    let (mut encryption, mut decryption, _) = credentials(mode, &["mlkem768"]);
    // Compare reference shaping rather than the fixed schedule used by correctness tests.
    encryption = encryption.replace(".100-35-35", "");
    decryption = decryption.replace(
        ".100-35-35",
        if gap {
            ".100-35-35.100-1000-1000.100-35-35"
        } else {
            ""
        },
    );
    if !resume {
        encryption = encryption.replace("0rtt", "1rtt");
    }
    (encryption, decryption)
}

fn mode_credentials(mode: &str) -> (String, String) {
    if mode == "none" {
        ("none".to_owned(), "none".to_owned())
    } else {
        let (encryption, decryption, _) = credentials(mode, &["mlkem768"]);
        (encryption, decryption)
    }
}
