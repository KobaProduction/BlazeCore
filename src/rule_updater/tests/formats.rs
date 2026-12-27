use super::*;
use crate::rule_set::{Behavior, Format};
use prost::Message;
#[derive(Clone, PartialEq, Message)]
struct Record {
    #[prost(string, tag = "1")]
    code: String,
    #[prost(bytes = "vec", tag = "2")]
    entry: Vec<u8>,
}
#[derive(Clone, PartialEq, Message)]
struct Data {
    #[prost(message, repeated, tag = "1")]
    records: Vec<Record>,
}
#[derive(Clone, PartialEq, Message)]
struct Domain {
    #[prost(int32, tag = "1")]
    kind: i32,
    #[prost(string, tag = "2")]
    name: String,
}
#[derive(Clone, PartialEq, Message)]
struct Cidr {
    #[prost(bytes = "vec", tag = "1")]
    ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    prefix: u32,
}
pub(super) fn metadata() {
    let dir = directory();
    for (url, cache, prefix, expected) in hints() {
        let mut source = source(url, &dir.path().join(cache));
        source.format = None;
        assert_eq!(source.format(prefix).unwrap(), expected);
        source.format = Some(Format::MihomoText);
        assert_eq!(source.format(prefix).unwrap(), Format::MihomoText);
    }
    reject_invalid_urls(dir.path());
    reject_intervals(dir.path());
    let mut local = RuleSource::from_path(dir.path().join("local.json"));
    local.update_interval = Some("7d".into());
    assert!(local.parsed_url().is_err());
}
type Hint = (&'static str, &'static str, &'static [u8], Format);
fn hints() -> Vec<Hint> {
    let mut cases = vec![
        (
            "https://example.com/list.srs?name=x.json",
            "cache.json",
            b"".as_slice(),
            Format::Srs,
        ),
        (
            "https://example.com/list.JSON",
            "cache.srs",
            b"",
            Format::SingboxJson,
        ),
    ];
    cases.extend(fallback_hints());
    cases
}
fn fallback_hints() -> Vec<Hint> {
    vec![
        (
            "https://example.com/download",
            "cache.json",
            b"",
            Format::SingboxJson,
        ),
        (
            "https://example.com/list.json",
            "cache.json",
            b"SRS\x02",
            Format::Srs,
        ),
    ]
}
fn reject_invalid_urls(dir: &Path) {
    for url in [
        "https://USER_SECRET:PASSWORD_SECRET@example.com/?QUERY_SECRET",
        "bad:QUERY_SECRET",
        "https://example.com/#SECRET",
    ] {
        let error = source(url, &dir.join("rules.json"))
            .parsed_url()
            .unwrap_err()
            .to_string();
        assert!(!error.contains("SECRET"));
    }
}
fn reject_intervals(dir: &Path) {
    for interval in [
        "0s",
        "-1d",
        "1",
        "1ms",
        "99999999999999999d",
        "366d",
        "",
        "7D",
    ] {
        let mut source = source("https://example.com/list.json", &dir.join("rules.json"));
        source.update_interval = Some(interval.into());
        assert!(source.parsed_url().is_err(), "{interval}");
    }
}
fn dat(entry: Vec<u8>) -> Vec<u8> {
    Data {
        records: vec![Record {
            code: "TEST".into(),
            entry,
        }],
    }
    .encode_to_vec()
}
type Decoder = (Format, Option<Behavior>, Option<&'static str>, Vec<u8>);
fn binary() -> Vec<Decoder> {
    vec![
        (Format::SingboxJson, None, None, VALID.to_vec()),
        (
            Format::Srs,
            None,
            None,
            include_bytes!("../../../tests/fixtures/rule_sets/singbox-v2.srs").to_vec(),
        ),
        (
            Format::Mrs,
            None,
            None,
            include_bytes!("../../../tests/fixtures/rule_sets/mihomo-domain.mrs").to_vec(),
        ),
    ]
}
fn textual() -> Vec<Decoder> {
    vec![
        (
            Format::MihomoText,
            Some(Behavior::Domain),
            None,
            b"example.com\n".to_vec(),
        ),
        (
            Format::MihomoYaml,
            Some(Behavior::Domain),
            None,
            b"payload:\n  - example.com\n".to_vec(),
        ),
    ]
}
fn geosite() -> Decoder {
    (
        Format::GeositeDat,
        None,
        Some("test"),
        dat(Domain {
            kind: 3,
            name: "example.com".into(),
        }
        .encode_to_vec()),
    )
}
fn geoip() -> Decoder {
    (
        Format::GeoipDat,
        None,
        Some("test"),
        dat(Cidr {
            ip: vec![192, 0, 2, 0],
            prefix: 24,
        }
        .encode_to_vec()),
    )
}
pub(super) async fn decoders() {
    let resources = new_scope(GlobalLimits::default());
    for case in binary()
        .into_iter()
        .chain(textual())
        .chain([geosite(), geoip()])
    {
        check_decoder(case, &resources).await;
    }
}
async fn check_decoder(case: Decoder, resources: &Arc<ResourceScope>) {
    let (format, behavior, code, bytes) = case;
    let dir = directory();
    let path = dir.path().join("cache");
    let (url, fixture) = serve(response(200, "", &bytes)).await;
    let mut source = source(&url, &path);
    source.format = Some(format);
    source.behavior = behavior;
    source.code = code.map(str::to_owned);
    crate::rule_set::load_memory(&source, &bytes, blake3::hash(&bytes), 0).unwrap();
    assert_eq!(
        update(&source, Limits::default(), resources).await.unwrap(),
        Outcome::Updated,
        "{format:?}"
    );
    fixture.await.unwrap();
    assert_eq!(std::fs::read(path).unwrap(), bytes);
}
