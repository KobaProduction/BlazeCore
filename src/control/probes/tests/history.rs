use super::*;

type Input = HashMap<String, String>;
pub(super) fn validation() {
    let valid = HashMap::from([
        ("url".into(), "https://probe.invalid/".into()),
        ("timeout".into(), "1000".into()),
    ]);
    for missing in ["url", "timeout"] {
        let mut query = valid.clone();
        query.remove(missing);
        assert_eq!(
            ProbeQuery::parse(&query, false).err().unwrap().kind(),
            io::ErrorKind::InvalidInput
        );
    }
    urls(&valid);
    timeouts(&valid);
    statuses(&valid);
}
fn urls(valid: &Input) {
    let prefix = "https://probe.invalid/";
    let longest = format!("{prefix}{}", "x".repeat(2048 - prefix.len()));
    for (url, accepted) in [
        ("http://probe.invalid/", true),
        ("https://[2001:db8::1]:8443/path?x=1", true),
        (longest.as_str(), true),
        (&format!("{longest}x"), false),
        ("not a URL", false),
        ("ftp://probe.invalid/", false),
        ("https://user@probe.invalid/", false),
        ("https://:password@probe.invalid/", false),
        ("https://probe.invalid/#fragment", false),
        ("https://", false),
    ] {
        let mut query = valid.clone();
        query.insert("url".into(), url.into());
        assert_eq!(ProbeQuery::parse(&query, false).is_ok(), accepted, "{url}");
    }
}
fn timeouts(valid: &Input) {
    for (timeout, single, group) in [
        ("0", false, false),
        ("1", true, true),
        ("32767", true, true),
        ("32768", false, true),
        ("60000", false, true),
        ("60001", false, false),
        ("-1", false, false),
        ("invalid", false, false),
    ] {
        let mut query = valid.clone();
        query.insert("timeout".into(), timeout.into());
        for (is_group, accepted) in [(false, single), (true, group)] {
            assert_eq!(
                ProbeQuery::parse(&query, is_group).is_ok(),
                accepted,
                "timeout={timeout}, group={is_group}"
            );
        }
    }
}
fn statuses(valid: &Input) {
    for (expected, ranges) in [
        ("", vec![]),
        (" * ", vec![]),
        ("200/204", vec![(200, 200), (204, 204)]),
        (" 200-299 , 304 ", vec![(200, 299), (304, 304)]),
    ] {
        let mut query = valid.clone();
        query.insert("expected".into(), expected.into());
        let parsed = ProbeQuery::parse(&query, false).unwrap();
        assert_eq!(parsed.expected, ranges, "{expected}");
        assert_eq!(parsed.timeout, Duration::from_secs(1));
    }
    invalid_statuses(valid);
}
fn invalid_statuses(valid: &Input) {
    for expected in [
        "204-200", "invalid", "200-", "65536", "99", "600", "200-600",
    ] {
        let mut query = valid.clone();
        query.insert("expected".into(), expected.into());
        assert_eq!(
            ProbeQuery::parse(&query, false).err().unwrap().kind(),
            io::ErrorKind::InvalidInput,
            "{expected}"
        );
    }
}
use crate::control::url_test::AutomaticGroups;
pub(super) fn url_scope() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let state = ProbeState::new(Arc::new(Answers(Vec::new())), Vec::new(), &resources);
    let automatic = Default::default();
    let members = vec!["a".into(), "b".into()];
    let mut probe = filtered_attempts(&state, &members, &automatic);

    for index in 1..=8 {
        probe.url = url::Url::parse(&format!("https://filtered.invalid/{index}")).unwrap();
        state.record_full_budget_attempt("a", &probe, &automatic);
    }
    probe.expected.clear();
    assert_independent(&state, &members, &mut probe);
    for index in 1..=8 {
        probe.url = url::Url::parse(&format!("https://probe.invalid/{index}")).unwrap();
        state.record_full_budget_attempt("a", &probe, &automatic);
    }
    assert_retained_attempts(&state, "https://probe.invalid/", 1, 9, false);
    assert_retained_attempts(&state, "https://filtered.invalid/", 1, 9, true);
    assert!(state.history.lock().is_empty());
}

fn assert_independent(state: &ProbeState, members: &[String], probe: &mut ProbeQuery) {
    probe.url = url::Url::parse("https://probe.invalid/0").unwrap();
    let mut indices = vec![0, 1];
    state.order_members(&mut indices, members, probe);
    assert_eq!(indices, [1, 0]);
    indices = vec![0, 1];
    probe.url = url::Url::parse("https://probe.invalid/1").unwrap();
    state.order_members(&mut indices, members, probe);
    assert_eq!(indices, [0, 1]);
}
fn filtered_attempts(
    state: &ProbeState,
    members: &[String],
    automatic: &AutomaticGroups,
) -> ProbeQuery {
    let mut indices = vec![0, 1];
    let mut probe = query();
    probe.url = url::Url::parse("https://probe.invalid/0").unwrap();
    state.record_full_budget_attempt("a", &probe, automatic);
    state.order_members(&mut indices, members, &probe);
    assert_eq!(indices, [1, 0]);
    indices = vec![0, 1];
    probe.expected = vec![(204, 204)];
    state.order_members(&mut indices, members, &probe);
    assert_eq!(indices, [0, 1]);
    state.record_full_budget_attempt("b", &probe, automatic);
    indices = vec![1, 0];
    state.order_members(&mut indices, members, &probe);
    assert_eq!(indices, [0, 1]);
    probe
}
pub(super) fn eviction() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let state = ProbeState::new(Arc::new(Answers(Vec::new())), Vec::new(), &resources);
    let mut automatic = crate::control::url_test::AutomaticGroups::default();
    let mut probe = query();
    configure(&state, &mut automatic, &mut probe);
    evict(&state, &automatic, &mut probe);
    probe.expected.clear();
    for index in 0..12 {
        probe.url = url::Url::parse(&format!("http://probe.invalid/{index}")).unwrap();
        let mut indices = [0, 1];
        state.order_members(&mut indices, &["a".into(), "b".into()], &probe);
        assert_eq!(indices, [1, 0]);
    }
    assert_retained_attempts(&state, "http://probe.invalid/", 0, 12, false);
    assert_retained_attempts(&state, "http://other.invalid/", 4, 12, false);
    assert_retained_attempts(&state, "http://probe.invalid/", 4, 12, true);
}

fn configure(state: &ProbeState, automatic: &mut AutomaticGroups, probe: &mut ProbeQuery) {
    for index in 0..12 {
        probe.url = url::Url::parse(&format!("http://probe.invalid/{index}")).unwrap();
        automatic
            .insert(
                format!("group-{index}"),
                crate::config::UrlTestConfig {
                    strategy: Default::default(),
                    fallback: None,
                    expected_status: None,
                    url: probe.url.to_string(),
                    interval: 10,
                    timeout: 1000,
                    tolerance: 50,
                    lazy: false,
                },
                vec!["a".into(), "b".into()],
            )
            .unwrap();
        state.record_full_budget_attempt("a", probe, automatic);
    }
}
fn evict(state: &ProbeState, automatic: &AutomaticGroups, probe: &mut ProbeQuery) {
    for index in 0..12 {
        probe.url = url::Url::parse(&format!("http://other.invalid/{index}")).unwrap();
        probe.expected.clear();
        state.record_full_budget_attempt("a", probe, automatic);
        probe.url = url::Url::parse(&format!("http://probe.invalid/{index}")).unwrap();
        probe.expected = vec![(204, 204)];
        state.record_full_budget_attempt("a", probe, automatic);
    }
}
fn assert_retained_attempts(
    state: &ProbeState,
    prefix: &str,
    oldest: usize,
    end: usize,
    filtered: bool,
) {
    let attempts = state.full_budget_attempts.lock();
    for index in 0..end {
        let url = format!("{prefix}{index}");
        assert_eq!(
            attempts
                .last(
                    "a",
                    ProbeKey {
                        url: &url,
                        filtered
                    }
                )
                .is_some(),
            index >= oldest,
            "{url}"
        );
    }
}
pub(super) fn retention() {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let state = ProbeState::new(Arc::new(Answers(Vec::new())), Vec::new(), &resources);
    let mut value = json!({});
    state.decorate("proxy", &mut value);
    assert_eq!(value, json!({"alive":true, "history":[]}));
    for delay in 1..=12 {
        state.record("proxy", "https://probe.invalid/0", delay, true);
    }
    state.decorate("proxy", &mut value);
    assert_eq!(delays(&value["history"]), (3..=12).collect::<Vec<_>>());
    assert_eq!(
        value["extra"]["https://probe.invalid/0"]["history"],
        value["history"]
    );
    check_eviction(&state, &mut value);
    assert_status_mismatch_retains_global_reachability(&state, &mut value);
}
fn delays(samples: &Value) -> Vec<u64> {
    samples
        .as_array()
        .unwrap()
        .iter()
        .map(|sample| sample["delay"].as_u64().unwrap())
        .collect::<Vec<_>>()
}
fn check_eviction(state: &ProbeState, value: &mut Value) {
    for index in 1..8 {
        state.record("proxy", &format!("https://probe.invalid/{index}"), 20, true);
    }
    state.record("proxy", "https://probe.invalid/0", 30, false);
    state.record("proxy", "https://probe.invalid/8", 40, true);
    state.decorate("proxy", value);
    let extra = value["extra"].as_object().unwrap();
    assert_eq!(
        extra.keys().cloned().collect::<Vec<_>>(),
        [2, 3, 4, 5, 6, 7, 0, 8].map(|index| format!("https://probe.invalid/{index}"))
    );
    assert_eq!(
        delays(&extra["https://probe.invalid/0"]["history"]),
        (4..=12).chain([0]).collect::<Vec<_>>()
    );
    assert_eq!(extra["https://probe.invalid/0"]["alive"], false);
}
fn assert_status_mismatch_retains_global_reachability(state: &ProbeState, value: &mut Value) {
    state.record("proxy", "https://probe.invalid/8", 50, false);
    state.decorate("proxy", value);
    assert_eq!(value["alive"], true);
    assert_eq!(value["history"].as_array().unwrap().len(), 10);
    assert_eq!(
        value["history"].as_array().unwrap().last().unwrap()["delay"],
        50
    );
    assert_eq!(value["extra"]["https://probe.invalid/8"]["alive"], false);
    assert_eq!(
        value["extra"]["https://probe.invalid/8"]["history"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["delay"],
        0
    );
    assert_timeout(state, value);
}
fn assert_timeout(state: &ProbeState, value: &mut Value) {
    state.record("proxy", "https://probe.invalid/8", 0, false);
    state.decorate("proxy", value);
    assert_eq!(value["alive"], false);
    let mut untouched = json!({});
    state.decorate("other", &mut untouched);
    assert_eq!(untouched, json!({"alive":true, "history":[]}));
}
const V4: [(&str, bool); 11] = [
    ("127.0.0.1", true),
    ("0.0.0.0", true),
    ("169.254.1.1", true),
    ("224.0.0.1", true),
    ("255.255.255.255", true),
    ("198.17.255.255", false),
    ("198.18.0.0", true),
    ("198.19.255.255", true),
    ("198.20.0.0", false),
    ("192.0.2.1", false),
    ("10.0.0.1", false),
];
const V6: [(&str, bool); 10] = [
    ("::", true),
    ("::1", true),
    ("fe80::1", true),
    ("ff02::1", true),
    ("2001:db8::1", false),
    ("fc00::1", false),
    ("::127.0.0.1", false),
    ("::ffff:127.0.0.1", true),
    ("::ffff:198.18.0.1", true),
    ("::ffff:192.0.2.1", false),
];
pub(super) fn addresses() {
    for (address, denied) in V4.into_iter().chain(V6) {
        assert_eq!(forbidden(address.parse().unwrap()), denied, "{address}");
    }
}
