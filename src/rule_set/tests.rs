use super::*;

#[test]
fn failed_or_cached_source_does_not_charge_new_retained_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("rules.json");
    let source = RuleSource::from_path(path.clone());
    let mut compiler = Compiler::default();
    compiler.charge(4_096, 7).unwrap();

    std::fs::write(&path, b"invalid json").unwrap();
    assert!(load_source(&source, &mut compiler).is_err());
    assert_eq!(compiler.charged_bytes(), 4_096);
    assert!(compiler.sources.is_empty());

    check_missing_memory(&source, &mut compiler);
    let first = load_source(&source, &mut compiler).unwrap();
    let retained = 4_096 + first.retained_bytes();
    assert_eq!(compiler.charged_bytes(), retained);
    let cached = load_source(&source, &mut compiler).unwrap();
    assert!(Arc::ptr_eq(&first, &cached));
    assert_eq!(compiler.charged_bytes(), retained);
}
fn check_missing_memory(source: &RuleSource, compiler: &mut Compiler) {
    let path = &source.path;
    std::fs::write(
        path,
        br#"{"version":1,"rules":[{"domain":["example.com"]}]}"#,
    )
    .unwrap();
    compiler.remote_files.insert(path.clone(), None);
    compiler.memory = Some(MemorySources::new());
    let error = load_source(source, compiler).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("remote rules unavailable in memory")
    );
    assert_eq!(compiler.charged_bytes(), 4_096);
    compiler.remote_files.clear();
}
#[test]
fn programmatic_source_groups_must_be_nonempty() {
    let config = Config::RuleSourceGroup(crate::config::RuleSourceGroup {
        rule_source_group: "empty".into(),
        rules: Vec::new(),
    });
    let error = crate::config::create_server_configs(vec![config])
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "rule source group cannot be empty");
}

#[test]
fn format_detection_prefers_overrides_then_signatures_then_suffixes() {
    for (path, prefix, expected) in [
        ("source", b"SRS\x02".as_slice(), Some(Format::Srs)),
        ("wrong.json", b"SRS\x02", Some(Format::Srs)),
        ("source", &[0x28, 0xb5, 0x2f, 0xfd], Some(Format::Mrs)),
        ("list.SRS", b"", Some(Format::Srs)),
        ("list.mrs", b"", Some(Format::Mrs)),
        ("list.json", b"{}", Some(Format::SingboxJson)),
        ("list.yaml", b"payl", Some(Format::MihomoYaml)),
        ("list.yml", b"", Some(Format::MihomoYaml)),
        ("list.txt", b"exam", Some(Format::MihomoText)),
        ("list.dat", b"", None),
        ("list", b"{}", None),
        ("list", b"SR", None),
    ] {
        let mut source = RuleSource::from_path(path.into());
        assert_eq!(source.format(prefix).ok(), expected, "{path}");
        source.format = Some(Format::MihomoText);
        assert_eq!(source.format(prefix).unwrap(), Format::MihomoText);
    }
}

#[test]
fn detected_binary_sources_still_require_valid_payloads() {
    let dir = tempfile::tempdir().unwrap();
    for bytes in [
        include_bytes!("../../tests/fixtures/rule_sets/singbox-v2.srs").as_slice(),
        include_bytes!("../../tests/fixtures/rule_sets/mihomo-domain.mrs").as_slice(),
    ] {
        let path = dir.path().join("source.json");
        let source = RuleSource::from_path(path.clone());
        std::fs::write(&path, bytes).unwrap();
        load_source(&source, &mut Compiler::default()).unwrap();
        std::fs::write(&path, &bytes[..4]).unwrap();
        assert!(load_source(&source, &mut Compiler::default()).is_err());
    }
}

#[test]
fn escaped_json_keys_reserve_scratch_before_parsing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("escaped.json");
    std::fs::write(&path, format!(r#"{{"{}\n":0}}"#, "a".repeat(1024 * 1024))).unwrap();
    let source = RuleSource {
        format: Some(Format::SingboxJson),
        ..RuleSource::from_path(path)
    };
    let mut compiler = Compiler::default();
    compiler.charge(509 * 1024 * 1024, 0).unwrap();
    assert!(
        load_source(&source, &mut compiler)
            .unwrap_err()
            .to_string()
            .contains("budget")
    );
    assert_field_limit(&source);
}
fn assert_field_limit(source: &RuleSource) {
    assert!(
        load_source(source, &mut Compiler::default())
            .unwrap_err()
            .to_string()
            .contains("field name too long")
    );
}
#[test]
fn source_errors_preserve_context_and_error_kind() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("domains.json");
    let source = RuleSource {
        format: Some(Format::SingboxJson),
        ..RuleSource::from_path(path.clone())
    };
    let context = format!("rule source {}: ", path.display());
    let mut compiler = Compiler::default();
    let error = load_source(&source, &mut compiler).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotFound);
    assert!(error.to_string().starts_with(&context));
    assert!(compiler.sources.is_empty());

    check_bad_version(&source, &mut compiler, &context);
}
fn check_bad_version(source: &RuleSource, compiler: &mut Compiler, context: &str) {
    std::fs::write(&source.path, r#"{"version":6,"rules":[]}"#).unwrap();
    let error = load_source(source, compiler).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(
        error.to_string(),
        format!("{context}unsupported sing-box rule-set version (expected 1-5)")
    );
    assert!(compiler.sources.is_empty());
}
#[test]
fn shared_sources_and_strict_configuration() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("domains.json");
    std::fs::write(
        &path,
        r#"{"version":1,"rules":[{"domain_suffix":["example.com"]}]}"#,
    )
    .unwrap();
    let mut configs = shared_config();
    let mut compiler = Compiler::default();
    assert!(load(&mut configs, &mut Compiler::default()).is_err());
    anchor(&mut configs, &dir.path().join("config.json")).unwrap();
    load(&mut configs, &mut compiler).unwrap();
    assert!(Arc::ptr_eq(
        compiler.groups.compiled("a").unwrap(),
        compiler.groups.compiled("b").unwrap()
    ));
    let inline = load_source(&RuleSource::from_path(path), &mut compiler).unwrap();
    assert!(Arc::ptr_eq(&inline, compiler.groups.compiled("a").unwrap()));
    reject_duplicates(&configs);
}
fn shared_config() -> Vec<Config> {
    serde_json::from_str(
        r#"[{"rule_source_group": "a", "rules":["domains.json"]},
{"rule_source_group":"b","rules":[{"path":"domains.json","format":"singbox_json"}]}]"#,
    )
    .unwrap()
}
fn reject_duplicates(configs: &[Config]) {
    assert!(
        load(
            &mut [configs[0].clone(), configs[0].clone()],
            &mut Compiler::default()
        )
        .is_err()
    );
    assert!(
        serde_json::from_str::<Config>(
            r#"{"rule_source_group":"x","rules":[{"path":"x.json","unknown":true}]}"#
        )
        .is_err()
    );
}
