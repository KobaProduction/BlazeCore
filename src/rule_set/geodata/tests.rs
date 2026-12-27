use super::*;
use crate::rule_set::{Format, RuleSource, load_source};
use crate::rules::Outcome;
use std::sync::Arc;

#[test]
fn wire_validation_preserves_defaults_and_duplicate_rejection() {
    let name = [0x12, 1, b'a'];
    assert!(matches!(
        domain(&name, &[], &mut Compiler::default()).unwrap(),
        Some(Expression::DomainKeyword(names)) if names == ["a"]
    ));
    for fields in [vec![0x08, 0, 0x08, 0], name.to_vec()] {
        let bytes = [name.as_slice(), &fields].concat();
        assert_eq!(
            domain(&bytes, &[], &mut Compiler::default())
                .unwrap_err()
                .to_string(),
            "unsupported DAT domain field or enum"
        );
    }

    check_attributes();
    check_cidrs();
}
fn check_attributes() {
    for bytes in [
        &[][..],
        &[0x0a, 1, b'a'],
        &[0x10, 0],
        &[0x18, 7],
        &[0x10, 1, 0x0a, 1, b'a'],
    ] {
        validate_attribute(bytes).unwrap();
    }
    reject_attributes();
}
fn reject_attributes() {
    for bytes in [
        &[0x0a, 0, 0x0a, 0][..],
        &[0x10, 0, 0x10, 1],
        &[0x10, 1, 0x18, 7],
        &[0x18, 7, 0x10, 1],
        &[0x10, 2],
    ] {
        assert_eq!(
            validate_attribute(bytes).unwrap_err().to_string(),
            "unsupported or duplicate DAT attribute field"
        );
    }
}
fn check_cidrs() {
    let ip = [0x0a, 4, 192, 0, 2, 1];
    let mut ranges = IpRanges::default();
    cidr(&ip, &mut ranges).unwrap();
    let ranges = ranges.finish();
    assert!(ranges.contains("0.0.0.0".parse().unwrap()));
    assert!(ranges.contains("255.255.255.255".parse().unwrap()));
    assert!(!ranges.contains("::".parse().unwrap()));
    for fields in [ip.to_vec(), vec![0x10, 24, 0x10, 24]] {
        let bytes = [ip.as_slice(), &fields].concat();
        assert_eq!(
            cidr(&bytes, &mut IpRanges::default())
                .unwrap_err()
                .to_string(),
            "unsupported DAT CIDR field"
        );
    }
}

#[test]
fn attributes_are_charged_before_prost_materialization() {
    let mut bytes = vec![0x12, 1, b'a'];
    bytes.extend_from_slice(&[0x1a, 0].repeat(10_000));
    let mut budget = Compiler::default();
    budget.charge(511 * 1024 * 1024, 0).unwrap();
    assert!(
        domain(&bytes, &[], &mut budget)
            .unwrap_err()
            .to_string()
            .contains("budget")
    );
}

#[test]
fn literal_category_exclamation_is_not_selector_syntax() {
    let bytes = literal_category();
    let expression = decode(
        &bytes,
        false,
        "geolocation-!cn",
        &[],
        &mut Compiler::default(),
    )
    .unwrap();
    let predicate = Compiler::default().compile(expression).unwrap();
    assert_eq!(
        predicate.evaluate(Some("example.com"), None, 80),
        Outcome::Match
    );
    for code in ["!cn", "test@ads", "geosite:test"] {
        assert!(selector(code, true).is_err());
    }
}

fn literal_category() -> Vec<u8> {
    Sites {
        entries: vec![Site {
            code: "GEOLOCATION-!CN".into(),
            domains: vec![Domain {
                kind: 3,
                value: "example.com".into(),
                attributes: vec![],
            }],
        }],
    }
    .encode_to_vec()
}
mod records;
use records::*;

#[test]
fn equivalent_geosite_options_share_cached_predicates() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("geosite.dat");
    let bytes = sites_data();
    std::fs::write(&path, bytes).unwrap();
    let mut source = RuleSource {
        format: Some(Format::GeositeDat),
        code: Some("test".into()),
        attributes: vec!["ads".into(), "mobile".into()],
        ..RuleSource::from_path(path)
    };
    let mut compiler = Compiler::default();
    let first = load_source(&source, &mut compiler).unwrap();
    check_filters(&first);
    source.code = Some("TEST".into());
    source.attributes = vec!["MOBILE".into(), "ADS".into(), "ads".into()];
    let equivalent = load_source(&source, &mut compiler).unwrap();
    assert!(Arc::ptr_eq(&first, &equivalent));
    assert_eq!(compiler.sources.len(), 1);

    check_different(source, &mut compiler, &first);
}
fn check_filters(first: &crate::rules::Predicate) {
    assert_eq!(
        first.evaluate(Some("both.example"), None, 80),
        Outcome::Match
    );
    assert_eq!(first.evaluate(Some("ads.example"), None, 80), Outcome::Miss);
}
fn check_different(
    mut source: RuleSource,
    compiler: &mut Compiler,
    first: &Arc<crate::rules::Predicate>,
) {
    source.attributes = vec!["ads".into()];
    let different = load_source(&source, compiler).unwrap();
    assert!(!Arc::ptr_eq(first, &different));
    assert_eq!(
        different.evaluate(Some("ads.example"), None, 80),
        Outcome::Match
    );
    assert_eq!(compiler.sources.len(), 2);

    source.code = Some("ABSENT".into());
    let error = load_source(&source, compiler).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("DAT category \"ABSENT\" not found")
    );
    assert_eq!(compiler.sources.len(), 2);
}
fn sites_data() -> Vec<u8> {
    Sites {
        entries: vec![Site {
            code: "TEST".into(),
            domains: [
                ("both.example", vec!["ads", "mobile"]),
                ("ads.example", vec!["ads"]),
            ]
            .into_iter()
            .map(|(value, attrs)| site_domain(value, attrs))
            .collect(),
        }],
    }
    .encode_to_vec()
}
fn site_domain(value: &str, attributes: Vec<&str>) -> Domain {
    Domain {
        kind: 3,
        value: value.into(),
        attributes: attributes
            .into_iter()
            .map(|key| Attribute {
                key: key.into(),
                value: Some(attribute::Value::Bool(true)),
            })
            .collect(),
    }
}

#[test]
fn geoip_cache_preserves_distinct_categories() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("geoip.dat");
    let bytes = geo_data();
    std::fs::write(&path, bytes).unwrap();
    let mut source = RuleSource {
        format: Some(Format::GeoipDat),
        code: Some("test".into()),
        ..RuleSource::from_path(path)
    };
    let mut compiler = Compiler::default();
    let first = load_source(&source, &mut compiler).unwrap();
    source.code = Some("TEST".into());
    assert!(Arc::ptr_eq(
        &first,
        &load_source(&source, &mut compiler).unwrap()
    ));
    assert_eq!(compiler.sources.len(), 1);

    check_other(source, &mut compiler, &first);
}
fn check_other(
    mut source: RuleSource,
    compiler: &mut Compiler,
    first: &Arc<crate::rules::Predicate>,
) {
    source.code = Some("other".into());
    let different = load_source(&source, compiler).unwrap();
    assert!(!Arc::ptr_eq(first, &different));
    let ip = Some("192.0.2.1".parse().unwrap());
    assert_eq!(first.evaluate(None, ip, 80), Outcome::Match);
    assert_eq!(different.evaluate(None, ip, 80), Outcome::Miss);
    assert_eq!(compiler.sources.len(), 2);

    source.attributes = vec!["ADS".into()];
    let error = load_source(&source, compiler).unwrap_err();
    assert!(error.to_string().contains("GeoIP has no attribute filters"));
    assert_eq!(compiler.sources.len(), 2);
}
fn geo_data() -> Vec<u8> {
    GeoIps {
        entries: ["TEST", "OTHER"]
            .into_iter()
            .map(|code| GeoIp {
                code: code.into(),
                reverse: code == "OTHER",
                cidrs: vec![Cidr {
                    ip: vec![192, 0, 2, 0],
                    prefix: 24,
                }],
            })
            .collect(),
    }
    .encode_to_vec()
}

#[test]
fn selected_category_duplicates_and_unselected_framing_reject() {
    check_duplicates();
    check_framing();
    check_reverse();
}
fn check_duplicates() {
    let category = Site {
        code: "TEST".into(),
        domains: vec![],
    };
    let bytes = Sites {
        entries: vec![category.clone(), category],
    }
    .encode_to_vec();
    assert_eq!(
        decode(&bytes, false, "test", &[], &mut Compiler::default())
            .unwrap_err()
            .to_string(),
        "duplicate selected DAT category"
    );
    assert_eq!(
        decode(&bytes, false, "absent", &[], &mut Compiler::default())
            .unwrap_err()
            .to_string(),
        "DAT category \"absent\" not found"
    );
}
fn check_framing() {
    let unsupported = "unsupported or duplicate DAT category field";
    for code in ["a", "absent"] {
        for (category, error) in [
            (vec![0x12, 0], "DAT category has no code"),
            (vec![0x0a, 1, b'a', 0x0a, 1, b'a'], unsupported),
            (vec![0x0a, 1, b'a', 0x18, 2], unsupported),
        ] {
            let mut bytes = vec![0x0a, category.len() as u8];
            bytes.extend(category);
            assert_eq!(
                decode(&bytes, true, code, &[], &mut Compiler::default())
                    .unwrap_err()
                    .to_string(),
                error
            );
        }
    }
}
fn check_reverse() {
    // Duplicate reverse flags are checked only in the selected category.
    let bytes = [0x0a, 7, 0x0a, 1, b'a', 0x18, 0, 0x18, 1];
    assert_eq!(
        decode(&bytes, true, "a", &[], &mut Compiler::default())
            .unwrap_err()
            .to_string(),
        "duplicate or unsupported DAT category field"
    );
    assert_eq!(
        decode(&bytes, true, "absent", &[], &mut Compiler::default())
            .unwrap_err()
            .to_string(),
        "DAT category \"absent\" not found"
    );
}

#[test]
fn categories_domain_kinds_and_boolean_attributes() {
    let sites = domain_sites();
    let bytes = sites.encode_to_vec();
    let expression = decode(
        &bytes,
        false,
        "test",
        &["ads".into()],
        &mut Compiler::default(),
    )
    .unwrap();
    let p = Compiler::default().compile(expression).unwrap();
    assert_domains(&p);
    assert!(decode(&bytes, false, "absent", &[], &mut Compiler::default()).is_err());
    assert!(decode(&bytes, false, "test@ads", &[], &mut Compiler::default()).is_err());
    reject_unknown(sites);
}
fn assert_domains(p: &crate::rules::Predicate) {
    for name in [
        "a.keyword.example",
        "regex27",
        "suffix.example",
        "a.suffix.example",
        "exact.example",
    ] {
        assert_eq!(p.evaluate(Some(name), None, 80), Outcome::Match);
    }
    assert_eq!(p.evaluate(Some("a.exact.example"), None, 80), Outcome::Miss);
    assert_eq!(p.evaluate(Some("false.example"), None, 80), Outcome::Miss);
}
fn domain_sites() -> Sites {
    let domains = enabled_domains();
    let mut sites = Sites {
        entries: vec![Site {
            code: "TEST".into(),
            domains,
        }],
    };
    sites.entries[0].domains.push(Domain {
        kind: 3,
        value: "false.example".into(),
        attributes: vec![ads(false)],
    });
    sites
}
fn enabled_domains() -> Vec<Domain> {
    [
        (0, "keyword"),
        (1, "^regex[0-9]+$"),
        (2, "suffix.example"),
        (3, "exact.example"),
    ]
    .into_iter()
    .map(|(kind, value)| Domain {
        kind,
        value: value.into(),
        attributes: vec![ads(true)],
    })
    .collect()
}
fn ads(value: bool) -> Attribute {
    Attribute {
        key: "ads".into(),
        value: Some(attribute::Value::Bool(value)),
    }
}
fn reject_unknown(mut sites: Sites) {
    sites.entries[0].domains[0].kind = 99;
    assert!(
        decode(
            &sites.encode_to_vec(),
            false,
            "test",
            &[],
            &mut Compiler::default()
        )
        .is_err()
    );
}

#[test]
fn cidr_reverse_family_and_strict_wire_validation() {
    let bytes = reverse_data();
    let p = Compiler::default()
        .compile(decode(&bytes, true, "test", &[], &mut Compiler::default()).unwrap())
        .unwrap();
    assert_reversed(&p);
    for n in 1..bytes.len() {
        assert!(decode(&bytes[..n], true, "test", &[], &mut Compiler::default()).is_err());
    }
    let mut unknown = bytes.clone();
    prost::encoding::encode_key(2, WireType::Varint, &mut unknown);
    prost::encoding::encode_varint(0, &mut unknown);
    assert!(decode(&unknown, true, "test", &[], &mut Compiler::default()).is_err());
    reject_bad_cidr(&bytes);
}
fn reverse_data() -> Vec<u8> {
    GeoIps {
        entries: vec![GeoIp {
            code: "TEST".into(),
            reverse: true,
            cidrs: vec![
                Cidr {
                    ip: vec![192, 0, 2, 0],
                    prefix: 24,
                },
                ipv6(),
            ],
        }],
    }
    .encode_to_vec()
}
fn ipv6() -> Cidr {
    Cidr {
        ip: "2001:db8::"
            .parse::<std::net::Ipv6Addr>()
            .unwrap()
            .octets()
            .to_vec(),
        prefix: 32,
    }
}
fn assert_reversed(p: &crate::rules::Predicate) {
    assert_eq!(
        p.evaluate(None, Some("192.0.2.1".parse().unwrap()), 80),
        Outcome::Miss
    );
    assert_eq!(
        p.evaluate(None, Some("2001:db8::1".parse().unwrap()), 80),
        Outcome::Miss
    );
    assert_eq!(
        p.evaluate(None, Some("198.51.100.1".parse().unwrap()), 80),
        Outcome::Match
    );
    assert_eq!(
        p.evaluate(Some("x"), None, 80),
        Outcome::Unknown { may_resolve: true }
    );
}
fn reject_bad_cidr(bytes: &[u8]) {
    assert!(
        decode(
            bytes,
            true,
            "test",
            &["ads".into()],
            &mut Compiler::default()
        )
        .is_err()
    );
    let malformed = Cidr {
        ip: vec![1, 2, 3, 4],
        prefix: 33,
    }
    .encode_to_vec();
    assert!(cidr(&malformed, &mut IpRanges::default()).is_err());
}
