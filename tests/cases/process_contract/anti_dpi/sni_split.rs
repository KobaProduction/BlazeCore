use std::{net::SocketAddr, time::Duration};

use rustls::SupportedProtocolVersion;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{
    PROTECTED, Process, initial_config, request_https, serve_https, tls_pair_with_version,
};

const SERVER_NAME_LIST_PREFIX_LEN: isize = 5;
const TLS10_RECORD_MINOR: u8 = 1;
const TLS12_RECORD_MINOR: u8 = 3;
type ExpectedSplits<'a> = (&'a [ExpectedCut], &'a [usize], Option<u8>);
type ClientHelloCase = (bool, Option<usize>, &'static SupportedProtocolVersion);
const TLS13_CASES: [ClientHelloCase; 5] = [
    (true, None, &rustls::version::TLS13),
    (false, None, &rustls::version::TLS13),
    (true, Some(43), &rustls::version::TLS13),
    (true, Some(47), &rustls::version::TLS13),
    (false, Some(47), &rustls::version::TLS13),
];

#[derive(Clone, Copy)]
enum ExpectedCut {
    FromSni(isize),
    BeforeHelloEnd(usize),
    FromCipherSuitesStart(isize),
    FromExtensionsStart(isize),
    FromExtensionStart(u16, isize),
    AbsentExtension(u16),
    ClientHelloChunks { step: usize, first_omitted: usize },
}

async fn check_client_hello_profile(
    profile: Value,
    markers: &[ExpectedCut],
    first_record_offsets: &[usize],
    first_record_minor: Option<u8>,
    cases: impl IntoIterator<Item = ClientHelloCase>,
) -> usize {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (proxy_addr, _directory, _proxy) = start_profile(&gateway, profile).await;
    let mut most_later_cuts = 0;
    for (enable_sni, max_record_payload, version) in cases {
        let split = count_splits(
            proxy_addr,
            &gateway,
            &origin,
            (enable_sni, max_record_payload, version),
            (markers, first_record_offsets, first_record_minor),
        )
        .await;
        most_later_cuts = most_later_cuts.max(split);
    }
    most_later_cuts
}

async fn start_profile(
    gateway: &tokio::net::TcpListener,
    profile: serde_json::Value,
) -> (SocketAddr, tempfile::TempDir, Process) {
    let placeholder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = placeholder.local_addr().unwrap();
    let mut config = initial_config(proxy_addr, gateway.local_addr().unwrap());
    config[0]["global_settings"]["anti_dpi_profiles"]["video"] = profile;
    config[1]["sniff"] = json!(false);
    config[1]["rules"][0]["conditions"] =
        json!({"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]});
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.json");
    std::fs::write(
        &path,
        blazecore_test_support::config::to_string(&config).unwrap(),
    )
    .unwrap();
    drop(placeholder);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    (proxy_addr, directory, proxy)
}

#[tokio::test]
async fn anti_dpi_sni_position_matches_the_actual_client_hello() {
    let cuts = check_client_hello_profile(
        json!({"strategy": "tls_record_split", "sni_split": "middle"}),
        &[ExpectedCut::FromSni(PROTECTED.len() as isize / 2)],
        &[],
        None,
        TLS13_CASES,
    )
    .await;
    assert!(cuts > 0, "no later TLS record was split");
}

#[tokio::test]
async fn anti_dpi_signed_sni_positions_split_fragmented_client_hello() {
    let hostname_len = PROTECTED.len() as isize;
    let cuts = check_client_hello_profile(
        json!({
            "strategy": "tls_record_split",
            "record_split_offsets": [4, 8],
            "sni_split": ["start+1", "middle-1", "end-2", "end"],
        }),
        &[
            ExpectedCut::FromSni(1),
            ExpectedCut::FromSni(hostname_len / 2 - 1),
            ExpectedCut::FromSni(hostname_len - 2),
            ExpectedCut::FromSni(hostname_len),
        ],
        &[4, 8],
        None,
        TLS13_CASES,
    )
    .await;
    assert!(cuts >= 3, "multiple later TLS cuts were not exercised");
}

#[tokio::test]
async fn anti_dpi_sni_extension_data_start_splits_at_the_server_name_list_length() {
    let extension_data_start = -SERVER_NAME_LIST_PREFIX_LEN;
    let cuts = check_client_hello_profile(
        extension_data_profile(),
        &[
            ExpectedCut::FromSni(extension_data_start - 2),
            ExpectedCut::FromSni(extension_data_start),
            ExpectedCut::FromSni(extension_data_start + 2),
        ],
        &[4, 8],
        None,
        TLS13_CASES,
    )
    .await;
    assert!(
        cuts >= 2,
        "multiple extension cuts in later records were not exercised"
    );
}

#[tokio::test]
async fn anti_dpi_client_hello_boundaries_split_fragmented_tls_without_sni() {
    let cuts = check_client_hello_profile(
        json!({
            "strategy": "tcp_pipeline",
            "prepare": {
                "strategy": "tls_record_split",
                "sni_split": ["tls_client_hello_start+2", "tls_client_hello_end-2", "tls_client_hello_end-1"],
            },
            "tcp_hostname_split": {"points": ["tls_client_hello_start", "tls_client_hello_end"]},
        }),
        &[ExpectedCut::BeforeHelloEnd(2), ExpectedCut::BeforeHelloEnd(1)],
        &[2],
        None,
        [(false, Some(47), &rustls::version::TLS13)],
    )
    .await;
    assert!(cuts > 0, "no continuation TLS record was split");
}

#[tokio::test]
async fn anti_dpi_client_hello_cipher_suites_and_extensions_split_tls_without_sni() {
    let cuts = check_client_hello_profile(
        json!({
            "strategy": "tls_record_split",
            "sni_split": [
                "tls_cipher_suites_start", "tls_cipher_suites_start+1",
                "tls_extensions_start-1", "tls_extensions_start",
            ],
        }),
        &[
            ExpectedCut::FromCipherSuitesStart(0),
            ExpectedCut::FromCipherSuitesStart(1),
            ExpectedCut::FromExtensionsStart(-1),
            ExpectedCut::FromExtensionsStart(0),
        ],
        &[],
        None,
        [(false, Some(32), &rustls::version::TLS13)],
    )
    .await;
    assert_eq!(cuts, 4, "each marker must cut inside a continuation record");
}

#[tokio::test]
async fn anti_dpi_tls_extension_id_splits_fragmented_client_hello_without_sni() {
    const SUPPORTED_VERSIONS: u16 = 43;
    const SERVER_NAME: u16 = 0;
    let cuts = check_client_hello_profile(
        extension_id_profile(),
        &[
            ExpectedCut::FromExtensionStart(SUPPORTED_VERSIONS, -1),
            ExpectedCut::FromExtensionStart(SUPPORTED_VERSIONS, 0),
            ExpectedCut::FromExtensionStart(SUPPORTED_VERSIONS, 1),
            ExpectedCut::AbsentExtension(SERVER_NAME),
        ],
        &[],
        None,
        [(false, Some(32), &rustls::version::TLS13)],
    )
    .await;
    assert!(
        cuts >= 2,
        "supported_versions must split continuation records"
    );
}

#[tokio::test]
async fn anti_dpi_sni_splits_at_right_indexed_dns_labels() {
    // The certificate and SNI fixture use "protected.test".
    let cuts = check_client_hello_profile(
        dns_label_profile(),
        &[
            ExpectedCut::FromSni(1),
            ExpectedCut::FromSni(8),
            ExpectedCut::FromSni(12),
        ],
        &[],
        None,
        [
            (true, Some(47), &rustls::version::TLS13),
            (false, Some(47), &rustls::version::TLS13),
        ],
    )
    .await;
    assert!(cuts >= 2, "DNS labels must split continuation records");
}

#[tokio::test]
async fn anti_dpi_client_hello_chunking_skips_original_tls_seams_and_caps_new_cuts() {
    const STEP: usize = 12;
    const ORIGINAL_BYTES: usize = 32;
    let cuts = check_client_hello_profile(
        json!({"strategy": "tls_record_split", "client_hello_chunk_bytes": STEP}),
        &[ExpectedCut::ClientHelloChunks {
            step: STEP,
            first_omitted: 120,
        }],
        &[],
        None,
        [(false, Some(ORIGINAL_BYTES), &rustls::version::TLS13)],
    )
    .await;
    // Two new cuts precede the first seam. The cut at 108 still fits the
    // eight-cut budget because 96 was an existing seam.
    assert_eq!(cuts, 6);
}

#[tokio::test]
async fn anti_dpi_client_hello_record_version_changes_only_first_record() {
    let version = json!({
        "strategy": "tls_client_hello_record_version",
        "record_version": "tls12",
    });
    let pipeline = json!({
        "strategy": "tcp_pipeline",
        "prepare": version,
        "tcp_write_split": {"first_write_bytes": 5},
    });
    check_client_hello_profile(pipeline, &[], &[], Some(TLS12_RECORD_MINOR), TLS13_CASES).await;
    check_client_hello_profile(
        version,
        &[],
        &[],
        Some(TLS12_RECORD_MINOR),
        TLS13_CASES
            .into_iter()
            .chain([(false, None, &rustls::version::TLS12)]),
    )
    .await;
}

#[tokio::test]
async fn anti_dpi_pipeline_versions_split_client_hello_records_and_preserves_https() {
    let profile = json!({
        "strategy": "tcp_pipeline",
        "prepare": {
            "strategy": "tls_record_split",
            "record_version": "tls12",
            "record_split_offsets": [4],
        },
        "tcp_write_split": {"first_write_bytes": 5, "inter_write_delay_ms": 100},
    });
    // Rustls fragments this ClientHello into original 47-byte record payloads.
    // After splitting, the first two have lengths 4 and 43 and minor 3;
    // the original continuation records retain minor 1.
    check_client_hello_profile(
        profile,
        &[],
        &[4],
        Some(TLS12_RECORD_MINOR),
        [(true, Some(47), &rustls::version::TLS13)],
    )
    .await;
}

fn extension_data_profile() -> Value {
    json!({
        "strategy": "tls_record_split",
        "record_split_offsets": [4, 8],
        "sni_split": [
            "sni_extension_data_start-2",
            "sni_extension_data_start",
            "sni_extension_data_start+2",
        ],
    })
}

fn extension_id_profile() -> Value {
    json!({
        "strategy": "tls_record_split",
        "sni_split": [
            "tls_extension_start:43-1", "tls_extension_start:43", "tls_extension_start:43+1",
            "tls_extension_start:0",
        ],
    })
}

fn dns_label_profile() -> Value {
    json!({
        "strategy": "tls_record_split",
        "sni_split": [
            "dns_label_start:2+1", "dns_label_end:2-1",
            "dns_label_middle:1", "dns_label_start:3",
        ],
    })
}

#[path = "sni_split/records.rs"]
mod records;
use records::observe_hello;

async fn count_splits(
    proxy_addr: SocketAddr,
    gateway: &TcpListener,
    origin: &TcpListener,
    (enable_sni, max_record_payload, version): ClientHelloCase,
    (markers, first_record_offsets, first_record_minor): ExpectedSplits<'_>,
) -> usize {
    let (connector, acceptor, _) = tls_pair_with_version(enable_sni, max_record_payload, version);
    let ((), split, ()) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(
            request_https(proxy_addr, PROTECTED, &connector),
            observe_hello(
                gateway,
                origin.local_addr().unwrap(),
                enable_sni,
                (max_record_payload, markers),
                (first_record_offsets, first_record_minor)
            ),
            serve_https(origin, &acceptor),
        )
    })
    .await
    .expect("HTTPS over the ClientHello profile timed out");
    split
}
