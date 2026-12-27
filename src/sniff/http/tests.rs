use super::*;
mod invalid;
use blazecore_domain::anti_dpi::HostnameSplitPoint::{
    End, HttpHostHeaderStart, HttpMethodEnd, HttpRequestTargetEnd, HttpRequestTargetStart, Start,
};
#[test]
fn http_host_space_move_preserves_length_and_marker_targets_in_both_field_orders() {
    let host = "hOsT: \texample.test:80 \t\r\n";
    let agent = "uSeR-AgEnT: product/1 \t\r\n";
    let moved_host = "hOsT:\texample.test:80 \t\r\n";
    let moved_agent = "uSeR-AgEnT: product/1 \t \r\n";
    let request = |first, second| {
        format!(
            "POST /path HTTP/1.1\r\n{first}{second}Content-Length: 4\r\n\r\nbodyGET /next HTTP/1.1\r\nHost: next.test\r\n\r\n"
        ).into_bytes()
    };
    for (original, expected) in [
        (request(host, agent), request(moved_host, moved_agent)),
        (request(agent, host), request(moved_agent, moved_host)),
    ] {
        move_space(original, expected);
    }
}
fn move_space(original: Vec<u8>, expected: Vec<u8>) {
    let mut bytes = original;
    let Inspection::Finished(Some(parsed)) = fragmented(&bytes, bytes.len()) else {
        panic!("expected a validated HTTP request");
    };
    let mut fields = parsed.fields;
    let head_end = fields.head_end;
    assert!(fields.move_host_space_to_user_agent(&mut bytes));
    assert_eq!(bytes, expected);
    assert_eq!(fields.head_end, head_end);
    assert_eq!(fields.write_position(HttpRequestTargetEnd.into()), Some(10));
    check_positions(fields, bytes);
}
fn check_positions(mut fields: HttpHeadFields, mut bytes: Vec<u8>) {
    let name = fields.write_position(HttpHostHeaderStart.into()).unwrap();
    assert!(bytes[name..].starts_with(b"hOsT:"));
    let start = fields.write_position(Start.into()).unwrap();
    let end = fields.write_position(End.into()).unwrap();
    assert_eq!(&bytes[start..end], b"example.test");
    assert!(bytes[end..].starts_with(b":80"));
    assert!(fields.add_host_trailing_dot(&mut bytes));
    let dotted_end = fields.write_position(End.into()).unwrap();
    assert_eq!(&bytes[start..dotted_end], b"example.test.");
    assert!(bytes[dotted_end..].starts_with(b":80"));
}
#[test]
fn http_host_space_move_requires_a_literal_space_and_a_unique_nonempty_user_agent() {
    for fields in [
        "Host: example.test\r\n",
        "Host: example.test\r\nUser-Agent: \t \r\n",
        "Host: example.test\r\nUser-Agent: a\r\nuSeR-aGeNt: b\r\n",
        "Host:\texample.test\r\nUser-Agent: a\r\n",
        "Host:example.test\r\nUser-Agent: a\r\n",
    ] {
        let request = format!(
            "GET / HTTP/1.1\r\n{fields}\r\nGET /later HTTP/1.1\r\nHost: later.test\r\nUser-Agent: later\r\n\r\n"
        );
        let mut bytes = request.as_bytes().to_vec();
        let Inspection::Finished(Some(parsed)) = fragmented(&bytes, bytes.len()) else {
            panic!("expected a structurally complete HTTP request");
        };
        let mut fields = parsed.fields;
        assert!(!fields.move_host_space_to_user_agent(&mut bytes));
        assert_eq!(bytes, request.as_bytes());
    }
}

#[test]
fn http_host_trailing_dot_uses_only_eligible_dns_authorities() {
    for (request_line, host, inserts_dot) in [
        ("GET /path?x=1", "example.test", true),
        ("OPTIONS *", "example.test", true),
        ("GET /", "example.test.", false),
        ("GET /", "under_score.test", false),
        ("GET /", "127.0.0.1", false),
        ("GET http://example.test:8080/path", "example.test", false),
    ] {
        trailing_dot(request_line, host, inserts_dot);
    }
}
fn trailing_dot(request_line: &str, host: &str, inserts_dot: bool) {
    let request = |host| {
        format!(
            "{request_line} HTTP/1.1\r\nHost: \t{host}:8080 \t\r\nContent-Length: 4\r\n\r\nbody"
        )
        .into_bytes()
    };
    let mut bytes = request(host);
    let Inspection::Finished(Some(parsed)) = fragmented(&bytes, bytes.len()) else {
        panic!("expected a structurally complete HTTP request");
    };
    let mut fields = parsed.fields;
    assert_eq!(fields.add_host_trailing_dot(&mut bytes), inserts_dot);
    let expected = if inserts_dot { "example.test." } else { host };
    assert_eq!(bytes, request(expected));
}
#[test]
fn http_host_trailing_tab_preserves_whitespace_and_the_body_after_the_host() {
    let before = b"POST / HTTP/1.1\r\nHost: \texample.test:8080 \t ";
    let suffix = b"\r\nX-Padding: existing\r\nContent-Length: 4\r\n\r\nbody";
    let mut bytes = [before.as_slice(), suffix].concat();
    let Inspection::Finished(Some(parsed)) = fragmented(&bytes, bytes.len()) else {
        panic!("expected a validated HTTP request");
    };
    let mut fields = parsed.fields;
    assert!(fields.add_host_trailing_tab(&mut bytes));
    assert_eq!(bytes, [before.as_slice(), b"\t", suffix].concat());
}

#[test]
fn http_host_suffixes_obey_the_prepared_head_byte_limit_in_order() {
    let before = "GET / HTTP/1.1\r\nHost: example.test\r\nX-Large: ";
    for room in [0, 1, 2] {
        let value = "x".repeat(TcpInspectionLimit::MAX_BYTES as usize - before.len() - 4 - room);
        let mut bytes = format!("{before}{value}\r\n\r\n").into_bytes();
        let Inspection::Finished(Some(parsed)) = fragmented(&bytes, bytes.len()) else {
            panic!("expected a complete HTTP head");
        };
        let mut fields = parsed.fields;
        assert_eq!(fields.add_host_trailing_dot(&mut bytes), room >= 1);
        assert_eq!(fields.add_host_trailing_tab(&mut bytes), room == 2);
        assert_eq!(bytes.len(), TcpInspectionLimit::MAX_BYTES as usize);
        assert!(!fields.pad_host(&mut bytes, HttpHostPadding::new(1).unwrap()));
    }
}

#[test]
fn http_host_padding_requires_room_and_skips_conflicting_fields() {
    for input in conflicts() {
        let Inspection::Finished(Some(parsed)) = fragmented(input.as_bytes(), input.len()) else {
            panic!("expected a structurally complete HTTP request");
        };
        let mut fields = parsed.fields;
        let mut prepared = input.as_bytes().to_vec();
        assert!(!fields.pad_host(&mut prepared, HttpHostPadding::new(1).unwrap()));
        assert_eq!(prepared, input.as_bytes());
    }
}
fn conflicts() -> [String; 9] {
    let before = "GET / HTTP/1.1\r\nHost: example.test\r\n";
    let full = format!(
        "{before}{}\r\n",
        "X-Test: value\r\n".repeat(MAX_HEADERS - 1)
    );
    let large = large_request(before);
    let request = |header| format!("{before}{header}\r\n\r\n");
    [
        request("HOST: example.test"),
        request("x-PadDING:"),
        request("uPgRaDe: websocket"),
        request("Connection: keep-alive,\t UpGrAdE"),
        request("Connection: keep-alive,\t X-PaDDinG"),
        request("Transfer-Encoding: chunked"),
        request("Trailer: X-Padding"),
        full,
        large,
    ]
}
fn large_request(before: &str) -> String {
    let large_header = "X-Large: ";
    let long_value =
        "x".repeat(TcpInspectionLimit::MAX_BYTES as usize - before.len() - large_header.len() - 4);
    format!("{before}{large_header}{long_value}\r\n\r\n")
}
fn fragmented(bytes: &[u8], chunk_size: usize) -> Inspection {
    let mut probe = HttpProbe::default();
    let mut result = Inspection::NeedMore;
    for end in (chunk_size..bytes.len())
        .step_by(chunk_size)
        .chain([bytes.len()])
    {
        result = probe.inspect(&bytes[..end]);
        if matches!(result, Inspection::Finished(_)) {
            break;
        }
    }
    result
}

fn inspect(bytes: &[u8]) -> Option<String> {
    let expected = HttpProbe::default().inspect(bytes);
    for split in 0..=bytes.len() {
        let mut probe = HttpProbe::default();
        let mut result = probe.inspect(&bytes[..split]);
        if matches!(result, Inspection::NeedMore) {
            result = probe.inspect(bytes);
        }
        assert_eq!(result, expected, "split {split}: {bytes:?}");
    }
    for chunk_size in [1, 3, 17] {
        assert_eq!(
            fragmented(bytes, chunk_size),
            expected,
            "chunk {chunk_size}: {bytes:?}"
        );
    }
    match expected {
        Inspection::Finished(head) => head.and_then(|head| head.hostname),
        Inspection::NeedMore => panic!("expected completed inspection: {bytes:?}"),
    }
}

#[test]
fn origin_form_and_options_use_one_valid_host() {
    for line in [
        "GET / HTTP/1.0",
        "POST /path?q=yes HTTP/1.1",
        "GET /a%20b/%2F?q=%FF&next=/a?b HTTP/1.1",
        "GET /a%2fb?q=%ff HTTP/1.1",
        "GET /AZaz09-._~!$&'()*+,;=:@/? HTTP/1.1",
        "CUSTOM / HTTP/1.1",
        "OPTIONS * HTTP/1.1",
    ] {
        for host in [
            "example.com",
            "ExAmPlE.CoM.",
            "example.com:8080",
            "example.com.:0",
        ] {
            let request = format!("{line}\r\nhOsT:\t {host}\t \r\nOther: ok\r\n\r\nbody");
            assert_eq!(inspect(request.as_bytes()).as_deref(), Some("example.com"));
        }
    }
}

#[test]
fn invalid_or_ambiguous_heads_are_misses() {
    for headers in invalid::HEADERS {
        let request = format!("GET / HTTP/1.1\r\n{headers}\r\n");
        assert_eq!(inspect(request.as_bytes()), None, "{headers:?}");
    }
    for line in invalid::LINES {
        let request = format!("{line}\r\nHost: example.com\r\n\r\n");
        assert_eq!(inspect(request.as_bytes()), None, "{line:?}");
    }
    for request in [
        &b"GET / HTTP/1.1\nHost: example.com\n\n"[..],
        &b"GET / HTTP/1.1\r\nHost: example.com\rwrong\r\n\r\n"[..],
        &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..],
        &b"SSH-2.0\r\n"[..],
    ] {
        assert_eq!(inspect(request), None);
    }
}

#[test]
fn absolute_form_exposes_profile_fields_without_a_hostname_hint() {
    for (target, version, host) in [
        ("HTTP://EXAMPLE.com/a%2fb?next=%2F", "1.1", "example.COM:80"),
        ("https://example.com:443?x=%20", "1.0", "EXAMPLE.com"),
        ("https://example.com", "1.1", "example.com:443"),
        ("http://example.com.:8080", "1.1", "Example.COM.:8080"),
    ] {
        absolute(target, version, host);
    }
}
fn absolute(target: &str, version: &str, host: &str) {
    let request = format!("GET {target} HTTP/{version}\r\nhOsT: \t{host} \t\r\n\r\nbody");
    let Inspection::Finished(Some(parsed)) = fragmented(request.as_bytes(), 1) else {
        panic!("expected a validated absolute request");
    };
    assert!(parsed.hostname.is_none());
    let mut fields = parsed.fields;
    let mut prepared = request.into_bytes();
    fields.trim_ows(&mut prepared);
    let [header_name, domain] = fields.parts_mut(&mut prepared).unwrap();
    header_name.make_ascii_uppercase();
    domain.make_ascii_lowercase();
    target_offsets(&fields, &prepared, target);
    let expected = format!(
        "GET {target} HTTP/{version}\r\nHOST:{}\r\n\r\nbody",
        host.to_ascii_lowercase()
    );
    assert_eq!(prepared, expected.into_bytes());
}
fn target_offsets(fields: &HttpHeadFields, prepared: &[u8], target: &str) {
    let start = fields
        .write_position(HttpRequestTargetStart.into())
        .unwrap();
    let end = fields.write_position(HttpRequestTargetEnd.into()).unwrap();
    assert_eq!(&prepared[start..end], target.as_bytes());
    assert_eq!(prepared[end], b' ');
}
#[test]
fn absolute_form_rejects_ambiguous_authorities_and_invalid_targets() {
    for (target, headers) in invalid::ABSOLUTE {
        let request = format!("GET {target} HTTP/1.1\r\n{headers}\r\n");
        assert_eq!(
            fragmented(request.as_bytes(), 1),
            Inspection::Finished(None)
        );
    }
}

#[test]
fn header_count_is_bounded_and_duplicates_are_not_hidden() {
    for count in [127, 128, 129] {
        let mut request = "GET / HTTP/1.1\r\nHost: example.com\r\n".to_owned();
        request.push_str(&"X: y\r\n".repeat(count - 1));
        request.push_str("\r\n");
        assert_eq!(inspect(request.as_bytes()).is_some(), count <= MAX_HEADERS);
    }
    for duplicate_at in [MAX_HEADERS - 1, MAX_HEADERS, MAX_HEADERS + 1] {
        let mut request = "GET / HTTP/1.1\r\nHost: example.com\r\n".to_owned();
        request.push_str(&"X: y\r\n".repeat(duplicate_at - 2));
        request.push_str("hOsT: other.example\r\n\r\n");
        assert_eq!(inspect(request.as_bytes()), None, "header {duplicate_at}");
    }
}

#[test]
fn bounded_mutations_are_independent_of_fragment_boundaries() {
    for seed in [
        &b"GET /a%2fb?q=yes HTTP/1.1\r\nHost: Example.com.:80\r\n\r\nbody"[..],
        &b"OPTIONS * HTTP/1.0\r\nHost: first.example\r\nHost: second.example\r\n\r\n"[..],
        &b"GET / HTTP/1.1\r\nHost: example.com\r\n"[..],
    ] {
        for index in 0..seed.len() {
            for replacement in [0, b'\r', b'\n', b'\t', b' ', b'%', b':', 0xff] {
                mutate(seed, index, replacement);
            }
        }
    }
}
fn mutate(seed: &[u8], index: usize, replacement: u8) {
    let mut bytes = seed.to_vec();
    bytes[index] = replacement;
    let expected = HttpProbe::default().inspect(&bytes);
    for chunk_size in [1, 3, 17, 4096] {
        assert_eq!(
            fragmented(&bytes, chunk_size),
            expected,
            "index {index}, byte {replacement}, chunk {chunk_size}"
        );
    }
    canonical(expected);
}
fn canonical(expected: Inspection) {
    if let Inspection::Finished(Some(Head {
        hostname: Some(name),
        ..
    })) = expected
    {
        assert_eq!(name, name.to_ascii_lowercase());
        assert!(!name.ends_with('.'));
        assert!(name.parse::<IpAddr>().is_err());
    }
}
#[test]
fn write_points_use_complete_heads_and_require_a_valid_host_for_its_name() {
    let line = b"PATCH /path HTTP/1.1\r\n";
    let host = b"hOsT: example.com\r\n";
    let duplicate_hosts = [host.as_slice(), host.as_slice()].concat();
    for (fields, host_start) in [
        (&b""[..], None),
        (host.as_slice(), Some(line.len())),
        (duplicate_hosts.as_slice(), None),
        (&b"Host: 192.0.2.1\r\n"[..], None),
    ] {
        write_points(line, fields, host_start);
    }
    let incomplete = [line.as_slice(), host.as_slice()].concat();
    assert!(matches!(fragmented(&incomplete, 1), Inspection::NeedMore));
}
fn write_points(line: &[u8], fields: &[u8], host_start: Option<usize>) {
    let request = [line, fields, b"\r\n"].concat();
    let Inspection::Finished(Some(parsed)) = fragmented(&request, 1) else {
        panic!("expected a complete supported request head");
    };
    assert_eq!(parsed.fields.write_position(HttpMethodEnd.into()), Some(5));
    assert_eq!(
        parsed.fields.write_position(HttpHostHeaderStart.into()),
        host_start
    );
}
#[test]
fn request_target_points_survive_host_trim_and_support_asterisk_without_host() {
    for (request, method, target) in [
        (
            &b"GET /a%2fb?q=1 HTTP/1.1\r\nHost: \texample.com \t\r\n\r\nbody"[..],
            &b"GET "[..],
            &b"/a%2fb?q=1"[..],
        ),
        (
            &b"OPTIONS * HTTP/1.0\r\n\r\n"[..],
            &b"OPTIONS "[..],
            &b"*"[..],
        ),
    ] {
        trimmed(request, method, target);
    }
}
fn trimmed(request: &[u8], method: &[u8], target: &[u8]) {
    let Inspection::Finished(Some(parsed)) = fragmented(request, 1) else {
        panic!("expected a complete supported request head");
    };
    let mut fields = parsed.fields;
    let mut prepared = request.to_vec();
    fields.trim_ows(&mut prepared);
    let start = fields
        .write_position(HttpRequestTargetStart.into())
        .unwrap();
    let end = fields.write_position(HttpRequestTargetEnd.into()).unwrap();
    assert_eq!(&prepared[..start], method);
    assert_eq!(&prepared[start..end], target);
    assert_eq!(prepared[end], b' ');
    boundary(&fields, end);
}
fn boundary(fields: &HttpHeadFields, end: usize) {
    assert_eq!(
        fields.write_position(HostnameMarker::new(HttpRequestTargetEnd, 1)),
        Some(end + 1)
    );
    assert_eq!(
        fields.write_position(HostnameMarker::new(HttpRequestTargetStart, -100)),
        None
    );
}
#[test]
fn request_body_and_later_requests_are_not_parsed() {
    for first in ["Host: first.example\r\n", ""] {
        let request = format!(
            "POST / HTTP/1.1\r\n{first}Content-Length: 999\r\nExpect: 100-continue\r\n\r\n\0Host: body.example\r\nGET / HTTP/1.1\r\nHost: second.example\r\n\r\n"
        );
        assert_eq!(
            inspect(request.as_bytes()).as_deref(),
            (!first.is_empty()).then_some("first.example")
        );
    }
}

#[test]
fn tiny_fragments_advance_the_scan_without_reparsing_the_head() {
    let request = format!(
        "GET / HTTP/1.1\r\nHost: example.com\r\nX: {}\r\n\r\n",
        "a".repeat(60000)
    );
    let request_line_end = request.find("\r\n").unwrap() + 2;
    let mut probe = HttpProbe::default();
    incremental(&mut probe, &request, request_line_end);
    assert!(matches!(
        probe.inspect(request.as_bytes()),
        Inspection::Finished(Some(_))
    ));
    assert_eq!(probe.work.scanned_bytes, request.len());
    assert_eq!(probe.work.request_line_parses, 1);
    assert_eq!(probe.work.head_parses, 1);
}
fn incremental(probe: &mut HttpProbe, request: &str, request_line_end: usize) {
    for end in 1..request.len() {
        assert!(matches!(
            probe.inspect(&request.as_bytes()[..end]),
            Inspection::NeedMore
        ));
        assert_eq!(probe.scanned, end);
        assert_eq!(probe.work.scanned_bytes, end);
        assert_eq!(
            probe.work.request_line_parses,
            usize::from(end >= request_line_end)
        );
        assert_eq!(probe.work.head_parses, 0);
    }
}
