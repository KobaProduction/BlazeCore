use super::*;
pub(super) fn add_rules(
    spec: &Spec,
    redirect: [Option<u16>; 2],
    rule: &mut impl FnMut(&str, &str, Vec<Value>),
) {
    authorize_egress(spec, rule);
    track_replies(spec, rule);
    output(spec, rule);
    selection(spec, rule);
    capture(spec, rule);
    redirect_rules(spec, redirect, rule);
}
fn output(spec: &Spec, rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    check_bypass(spec, rule);
    skip_foreign(spec, rule);
    skip_untracked(rule);
    virtual_dns(spec, rule);
    reserved_destinations(rule);
    select_destinations(rule);
}
fn selection(spec: &Spec, rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    retain_captured(spec, rule);
    preserve_native(rule);
    exclude_destinations(rule);
    capture_dns(spec, rule);
    skip_on_link(rule);
}
fn capture(spec: &Spec, rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    drop_invalid(rule);
    check_handshake(spec, rule);
    capture_protocols(spec, rule);
    mark_capture(spec, rule);
}
fn parse_reserved(reserved: &[&str]) -> Vec<IpNetwork> {
    reserved.iter().map(|s| s.parse().unwrap()).collect()
}
fn authorize_egress(spec: &Spec, rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    let mask = spec.linux.mark_mask;
    let capture = spec.linux.capture_mark;
    // POSTROUTING sees the final device after mark/NAT rerouting. Missing conntrack
    // metadata must fall through to the drop, not authorize fallback traffic.
    rule(
        "egress",
        "authorized-egress",
        vec![
            matches(meta("oifname"), "==", json!(spec.name)),
            matches(meta("mark"), "==", json!(capture)),
            matches(masked(ct("mark"), mask), "==", json!(capture)),
            matches(ct("direction"), "==", json!("original")),
            json!({"return": null}),
        ],
    );
    rule("egress", "uncaptured-egress", drop_tun_egress(spec));
}
fn track_replies(spec: &Spec, rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    let capture = spec.linux.capture_mark;
    let mask = spec.linux.mark_mask;
    // Mark-aware reverse-path filters must find the private route for replies injected by the TUN.
    rule(
        "prerouting",
        "captured-reply",
        vec![
            matches(meta("iifname"), "==", json!(spec.name)),
            matches(masked(ct("mark"), mask), "==", json!(capture)),
            mark(meta("mark"), mask, capture),
        ],
    );
}
fn check_bypass(spec: &Spec, rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    let bypass = spec.linux.bypass_mark;
    let mask = spec.linux.mark_mask;
    rule(
        "output",
        "recursive-egress",
        vec![
            matches(masked(meta("mark"), mask), "==", json!(bypass)),
            matches(meta("oifname"), "==", json!(spec.name)),
            json!({"counter": null}),
            json!({"drop": null}),
        ],
    );
    rule(
        "output",
        "bypass",
        vec![
            matches(masked(meta("mark"), mask), "==", json!(bypass)),
            json!({"return": null}),
        ],
    );
}
fn skip_foreign(spec: &Spec, rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    let mask = spec.linux.mark_mask;
    rule(
        "output",
        "foreign-mark",
        vec![
            matches(masked(meta("mark"), !mask), "!=", json!(0)),
            json!({"return": null}),
        ],
    );
    rule(
        "output",
        "reply",
        vec![
            matches(ct("direction"), "==", json!("reply")),
            json!({"return": null}),
        ],
    );
}
fn skip_untracked(rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    rule(
        "output",
        "untracked",
        vec![
            matches(ct("state"), "==", json!("untracked")),
            json!({"return": null}),
        ],
    );
    rule(
        "output",
        "local",
        vec![
            matches(
                json!({"fib": {"result": "type", "flags": ["daddr"]}}),
                "==",
                json!("local"),
            ),
            json!({"return": null}),
        ],
    );
}
fn virtual_dns(spec: &Spec, rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    if spec.auto_dns {
        // Published resolver endpoints remain reachable with split routes and exclusions.
        for address in spec.dns_addresses().expect("validated automatic DNS peers") {
            let family = if address.is_ipv6() { "ip6" } else { "ip" };
            for protocol in ["tcp", "udp"] {
                rule(
                    "output",
                    "virtual-dns",
                    vec![
                        matches(payload(family, "daddr"), "==", json!(address)),
                        matches(payload(protocol, "dport"), "==", json!(53)),
                        json!({"goto": {"target": "capture"}}),
                    ],
                );
            }
        }
    }
}
const RESERVED: [(&str, &[&str]); 2] = [
    (
        "ip",
        &["0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/3"],
    ),
    ("ip6", &["::/127", "fe80::/10", "ff00::/8"]),
];
fn reserved_destinations(rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    for (family, reserved) in RESERVED {
        let networks = parse_reserved(reserved);
        rule(
            "output",
            "reserved",
            vec![
                matches(
                    payload(family, "daddr"),
                    "==",
                    json!({"set": prefixes(&networks, family == "ip6")}),
                ),
                json!({"return": null}),
            ],
        );
    }
}
fn select_destinations(rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    for (family, set) in [("ip", "@include4"), ("ip6", "@include6")] {
        rule(
            "output",
            "selected-address",
            vec![
                matches(payload(family, "daddr"), "==", json!(set)),
                json!({"goto": {"target": "select"}}),
            ],
        );
    }
}
fn retain_captured(spec: &Spec, rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    let mask = spec.linux.mark_mask;
    let capture = spec.linux.capture_mark;
    rule(
        "select",
        "retained-flow",
        vec![
            matches(masked(ct("mark"), mask), "==", json!(capture)),
            mark(meta("mark"), mask, capture),
            json!({"counter": null}),
            json!({"return": null}),
        ],
    );
}
fn preserve_native(rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    rule(
        "select",
        "confirmed-native-flow",
        vec![
            matches(ct("status"), "in", json!("confirmed")),
            json!({"return": null}),
        ],
    );
    rule(
        "select",
        "existing-native-flow",
        vec![
            matches(
                ct("state"),
                "==",
                json!({"set": ["established", "related"]}),
            ),
            json!({"return": null}),
        ],
    );
}
fn exclude_destinations(rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    for (family, set) in [("ip", "@exclude4"), ("ip6", "@exclude6")] {
        rule(
            "select",
            "excluded-address",
            vec![
                matches(payload(family, "daddr"), "==", json!(set)),
                json!({"return": null}),
            ],
        );
    }
}
fn capture_dns(spec: &Spec, rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    if spec.dns_hijack {
        for protocol in ["tcp", "udp"] {
            rule(
                "select",
                "dns",
                vec![
                    matches(payload(protocol, "dport"), "==", json!(53)),
                    json!({"goto": {"target": "capture"}}),
                ],
            );
        }
    }
}
fn skip_on_link(rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    for (family, set) in [("ip", "@onlink4"), ("ip6", "@onlink6")] {
        rule(
            "select",
            "onlink",
            vec![
                matches(payload(family, "daddr"), "==", json!(set)),
                json!({"return": null}),
            ],
        );
    }
}
fn drop_invalid(rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    rule(
        "capture",
        "untrackable",
        vec![
            matches(ct("state"), "==", json!("invalid")),
            json!({"drop": null}),
        ],
    );
}
fn check_handshake(spec: &Spec, rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    let capture = spec.linux.capture_mark;
    let mask = spec.linux.mark_mask;
    rule(
        "capture",
        "not-tcp-establishment",
        vec![
            matches(masked(ct("mark"), mask), "!=", json!(capture)),
            matches(
                json!({"&": [payload("tcp", "flags"), ["syn", "ack"]]}),
                "!=",
                json!("syn"),
            ),
            json!({"return": null}),
        ],
    );
}
fn capture_protocols(spec: &Spec, rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    let mut protocols = vec!["tcp", "udp"];
    if spec.icmp {
        protocols.extend(["icmp", "ipv6-icmp"]);
    }
    rule(
        "select",
        "capture-protocols",
        vec![
            matches(meta("l4proto"), "==", json!({"set": protocols})),
            json!({"goto": {"target": "capture"}}),
        ],
    );
}
fn mark_capture(spec: &Spec, rule: &mut impl FnMut(&str, &str, Vec<Value>)) {
    let capture = spec.linux.capture_mark;
    let mask = spec.linux.mark_mask;
    rule(
        "capture",
        "mark",
        vec![
            mark(ct("mark"), mask, capture),
            mark(meta("mark"), mask, capture),
            json!({"counter": null}),
        ],
    );
}
fn redirect_rules(
    spec: &Spec,
    redirect: [Option<u16>; 2],
    rule: &mut impl FnMut(&str, &str, Vec<Value>),
) {
    for (protocol, port) in ["ip", "ip6"].into_iter().zip(redirect) {
        let Some(port) = port else {
            continue;
        };
        redirect_tcp(spec, protocol, port, rule);
        guard_redirect(spec, protocol, port, rule);
    }
}
fn redirect_tcp(
    spec: &Spec,
    protocol: &str,
    port: u16,
    rule: &mut impl FnMut(&str, &str, Vec<Value>),
) {
    let mask = spec.linux.mark_mask;
    let capture = spec.linux.capture_mark;
    let gateway = spec
        .redirect_gateway(protocol == "ip6")
        .expect("validated redirect gateway");
    // Route nexthop, unlike OUTPUT interface metadata, reflects bound-device rerouting.
    rule(
        "redirect",
        "tcp",
        vec![
            matches(meta("l4proto"), "==", json!("tcp")),
            matches(masked(meta("mark"), mask), "==", json!(capture)),
            matches(payload(protocol, "daddr"), "!=", json!(gateway)),
            matches_nexthop(protocol, gateway),
            json!({"counter": null}),
            json!({"redirect": {"port": port}}),
        ],
    );
}
fn matches_nexthop(protocol: &str, gateway: std::net::IpAddr) -> Value {
    matches(
        json!({"rt": {"key": "nexthop", "family": protocol}}),
        "==",
        json!(gateway),
    )
}
fn guard_redirect(
    spec: &Spec,
    protocol: &str,
    port: u16,
    rule: &mut impl FnMut(&str, &str, Vec<Value>),
) {
    let destination = matches(payload("tcp", "dport"), "==", json!(port));
    for (label, condition) in redirect_rejections(spec) {
        let loopback = if protocol == "ip" { "127.0.0.1" } else { "::1" };
        rule(
            "guard",
            label,
            vec![
                matches(payload(protocol, "daddr"), "==", json!(loopback)),
                destination.clone(),
                condition,
                json!({"drop":null}),
            ],
        );
    }
}
fn redirect_rejections(spec: &Spec) -> [(&'static str, Value); 2] {
    let mask = spec.linux.mark_mask;
    let capture = spec.linux.capture_mark;
    [
        (
            "not-dnat",
            matches(masked(ct("status"), 32), "==", json!(0)),
        ),
        (
            "not-captured",
            matches(masked(ct("mark"), mask), "!=", json!(capture)),
        ),
    ]
}
