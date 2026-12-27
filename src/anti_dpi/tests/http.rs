use super::*;
use crate::sniff::StreamProbe;
use blazecore_domain::anti_dpi::{
    HostnameSplitPoint::{End, HttpHostHeaderStart, HttpMethodEnd, HttpRequestTargetEnd, Start},
    HttpHostOptions, HttpHostPadding,
};
pub(super) async fn trimmed() {
    let original = b"POST / HTTP/1.1\r\nHost: \texample.test:8080 \t \r\nContent-Length: 4\r\n\r\n";
    let trimmed = b"POST / HTTP/1.1\r\nHost:example.test:8080\r\nContent-Length: 4\r\n\r\n";
    let body = b"body";
    let start = b"POST / HTTP/1.1\r\nHost:".len();
    let end_to_head = i32::try_from(trimmed.len() - (start + b"example.test".len())).unwrap();
    let strategy = trim_plan(trim_positions(end_to_head));
    let (prefix, prepared) = apply(strategy, original, body).await;
    assert_eq!(
        prepared.write.unwrap().offsets(),
        [3, 4, start as u32, (start + 3) as u32, trimmed.len() as u32]
    );
    assert_eq!(prefix, [trimmed.as_slice(), body].concat());
}
fn trim_positions(end_to_head: i32) -> HostnameWritePlan {
    HostnameWritePlan::new(
        &[
            Start.into(),
            HostnameMarker::new(HttpMethodEnd, -1),
            HostnameMarker::new(HttpHostHeaderStart, 8),
            HostnameMarker::new(End, end_to_head),
            HostnameMarker::new(End, end_to_head + 1),
        ],
        &[NonZeroU16::new(4).unwrap()],
    )
    .unwrap()
}
fn trim_plan(write: HostnameWritePlan) -> Strategy {
    Strategy::TcpPipeline {
        prepare: TcpPreparation::HttpHostCase(
            HttpHostCase::with_host_options(
                None,
                blazecore_domain::anti_dpi::HttpHostOptions {
                    trim_host_ows: true,
                    ..Default::default()
                },
            )
            .unwrap(),
        ),
        write: TcpWritePlan::Hostname(write),
    }
}
async fn apply(strategy: Strategy, original: &[u8], body: &[u8]) -> (Vec<u8>, PreparedSplits) {
    let mut probe = StreamProbe::from_prefix([original, body].concat())
        .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
        .await
        .unwrap();
    let prepared = prepare_tcp_splits(
        strategy,
        Some(TcpPrefix {
            bytes: &mut probe.prefix,
            http_head_fields: probe.http_head_fields,
            tls: None,
            protocol: None,
        }),
        true,
    );
    (probe.prefix, prepared)
}
pub(super) async fn formatted() {
    let tail = b"bodyGET /next HTTP/1.1\r\nHost: untouched.test\r\n\r\n";
    let original = b"POST /abc HTTP/1.1\r\nHost: \texample.test:80 \t\r\nContent-Length: 4\r\n\r\n";
    let expected = b"POST /abc HTTP/1.1\r\nX-Padding: 00000\r\nhOsT:example.test.:80\t\r\nContent-Length: 4\r\n\r\n";
    let (prefix, prepared) = apply(format_plan(settings()), original, tail).await;
    let host_start = b"POST /abc HTTP/1.1\r\nX-Padding: 00000\r\n".len() as u32;
    assert_eq!(
        prepared.write.unwrap().offsets(),
        [
            9,
            host_start,
            host_start + 5,
            host_start + b"hOsT:example.test.".len() as u32
        ]
    );
    assert_eq!(prefix, [expected.as_slice(), tail].concat());
}
fn settings() -> HttpHostCase {
    HttpHostCase::with_host_options(
        Some("hOsT"),
        HttpHostOptions {
            trim_host_ows: true,
            host_trailing_dot: true,
            host_trailing_tab: true,
            host_padding: HttpHostPadding::new(5),
            ..HttpHostOptions::default()
        },
    )
    .unwrap()
}
fn format_plan(settings: HttpHostCase) -> Strategy {
    Strategy::TcpPipeline {
        prepare: TcpPreparation::HttpHostCase(settings),
        write: TcpWritePlan::Hostname(
            HostnameWritePlan::new(
                &[
                    HttpRequestTargetEnd.into(),
                    HttpHostHeaderStart.into(),
                    Start.into(),
                    End.into(),
                ],
                &[],
            )
            .unwrap(),
        ),
    }
}
type Case = (Option<&'static str>, bool, bool, &'static [u8]);
fn cases() -> [Case; 3] {
    [
        (
            Some("HOST"),
            false,
            false,
            &b"GET / HTTP/1.1\r\nHOST: \texample.test:8080 \t \r\n\r\n"[..],
        ),
        (
            None,
            true,
            false,
            &b"GET / HTTP/1.1\r\nHost: \tExAmPlE.TeSt:8080 \t \r\n\r\n"[..],
        ),
        (
            None,
            false,
            true,
            &b"GET / HTTP/1.1\r\nHost:example.test:8080\r\n\r\n"[..],
        ),
    ]
}
pub(super) async fn independent() {
    let original = b"GET / HTTP/1.1\r\nHost: \texample.test:8080 \t \r\n\r\n";
    for case in cases() {
        let (settings, expected) = independent_settings(case);
        let mut result = StreamProbe::from_prefix(original.to_vec())
            .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
            .await
            .unwrap();
        let fields = result.http_head_fields.as_mut().unwrap();
        assert!(rewrite_http_host(&mut result.prefix, fields, settings));
        assert_eq!(result.prefix, expected);
        assert!(!rewrite_http_host(&mut result.prefix, fields, settings));
    }
}

fn independent_settings((name, mix, trim, expected): Case) -> (HttpHostCase, &'static [u8]) {
    let settings = host_case(
        name,
        HttpHostOptions {
            mix_domain_case: mix,
            trim_host_ows: trim,
            ..Default::default()
        },
    );
    (settings, expected)
}
fn host_case(name: Option<&str>, options: HttpHostOptions) -> HttpHostCase {
    HttpHostCase::with_host_options(name, options).unwrap()
}
