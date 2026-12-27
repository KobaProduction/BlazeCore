use super::*;

#[test]
fn http_range_checks_exact_headers_and_bounds() {
    let range = maximum_range();
    let sampling = BodySampling::Range {
        range,
        prefix: None,
    };
    let mut headers = http::HeaderMap::new();
    let header = "bytes 18446744073709547520-18446744073709551615/*";
    headers.insert(
        http::header::CONTENT_RANGE,
        http::HeaderValue::from_static(header),
    );
    assert!(
        sampling
            .validate_response(http::StatusCode::PARTIAL_CONTENT, &headers)
            .is_ok()
    );
    check_lengths(sampling, &mut headers);
    check_status_and_duplicates(sampling, headers, header);
}

fn maximum_range() -> HttpByteRange {
    let range = HttpByteRange::new(u64::MAX - 4095, u64::MAX).unwrap();
    assert_eq!(range.byte_count(), 4096);
    assert!(HttpByteRange::new(0, u64::MAX).is_err());
    assert!(HttpByteRange::new(10, 9).is_err());
    range
}
fn check_lengths(sampling: BodySampling<'_>, headers: &mut http::HeaderMap) {
    for (length, expected) in [("4096", true), ("4096, 4096", true), ("4095", false)] {
        headers.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from_static(length),
        );
        assert_eq!(
            sampling
                .validate_response(http::StatusCode::PARTIAL_CONTENT, headers)
                .is_ok(),
            expected,
            "unexpected result for Content-Length {length}"
        );
    }
}
fn check_status_and_duplicates(
    sampling: BodySampling<'_>,
    mut headers: http::HeaderMap,
    header: &'static str,
) {
    headers.remove(http::header::CONTENT_LENGTH);
    assert!(
        sampling
            .validate_response(http::StatusCode::OK, &headers)
            .is_err()
    );
    headers.append(
        http::header::CONTENT_RANGE,
        http::HeaderValue::from_static(header),
    );
    assert!(
        sampling
            .validate_response(http::StatusCode::PARTIAL_CONTENT, &headers)
            .is_err()
    );
}

#[test]
fn http_range_samples_exact_body_through_end_of_stream() {
    let sampling = BodySampling::Range {
        range: HttpByteRange::new(2, 5).unwrap(),
        prefix: Some(b"ab"),
    };
    let mut sampler = sampling.sampler().unwrap();
    assert_eq!(sampler.observe(&b"a"[..]).unwrap(), None);
    assert_eq!(sampler.observe(&b"bcd"[..]).unwrap(), None);
    assert_eq!(sampler.finish().unwrap(), 4);

    check_short(sampling);
    check_long(sampling);
    check_mismatch(sampling);
}
fn check_short(sampling: BodySampling<'_>) {
    let mut sampler = sampling.sampler().unwrap();
    assert_eq!(sampler.observe(&b"abc"[..]).unwrap(), None);
    assert!(
        sampler
            .finish()
            .unwrap_err()
            .get_ref()
            .unwrap()
            .is::<RangeMismatch>()
    );
}
fn check_long(sampling: BodySampling<'_>) {
    let mut sampler = sampling.sampler().unwrap();
    assert_eq!(sampler.observe(&b"abcd"[..]).unwrap(), None);
    assert!(
        sampler
            .observe(&b"e"[..])
            .unwrap_err()
            .get_ref()
            .unwrap()
            .is::<RangeMismatch>()
    );
}
fn check_mismatch(sampling: BodySampling<'_>) {
    let mut sampler = sampling.sampler().unwrap();
    assert!(
        sampler
            .observe(&b"ac"[..])
            .unwrap_err()
            .get_ref()
            .unwrap()
            .is::<BodyPrefixMismatch>()
    );
}

#[test]
fn body_prefix_sampler_handles_frames_and_segmented_buffers() {
    let mut sampler = BodySampling::Prefix(b"prefix").sampler().unwrap();
    assert_eq!(sampler.observe(&b""[..]).unwrap(), None);
    assert_eq!(sampler.observe(&b"pr"[..]).unwrap(), None);
    let segments = (&b"ef"[..]).chain(&b"ix remainder"[..]);
    assert_eq!(sampler.observe(segments).unwrap(), Some(6));

    let mut sampler = BodySampling::Prefix(b"prefix").sampler().unwrap();
    assert_eq!(sampler.observe(&b"pre"[..]).unwrap(), None);
    let error = sampler.finish().unwrap_err();
    assert!(error.get_ref().unwrap().is::<BodyPrefixMismatch>());
}
