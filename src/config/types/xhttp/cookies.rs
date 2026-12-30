use super::*;

pub(super) fn header(headers: &BTreeMap<String, String>) -> Option<&str> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("cookie"))
        .map(|(_, value)| value.as_str())
}

pub(super) fn validate_upload(
    metadata: XhttpMetadata<'_>,
    padding: &XhttpPadding,
    mode: XhttpMode,
    uplink: &XhttpUplink,
    headers: Option<&BTreeMap<String, String>>,
) -> io::Result<()> {
    let packet = matches!(mode, XhttpMode::Auto | XhttpMode::PacketUp);
    if packet
        && matches!(
            uplink.uplink_data_placement,
            UplinkPlacement::Header | UplinkPlacement::Auto
        )
    {
        check_headers(metadata, padding, uplink.key(), headers)?;
    }
    validate(
        metadata,
        padding,
        packet.then_some(uplink),
        headers.and_then(header),
    )
}

fn check_headers(
    metadata: XhttpMetadata<'_>,
    padding: &XhttpPadding,
    payload: &str,
    headers: Option<&BTreeMap<String, String>>,
) -> io::Result<()> {
    let conflicts = |name: &str| {
        name.rsplit_once('-')
            .is_some_and(|(key, n)| key.eq_ignore_ascii_case(payload) && chunk_index(n))
    };
    let reserved = [metadata.session, metadata.sequence]
        .iter()
        .any(|field| field.placement == XhttpPlacement::Header && conflicts(field.key));
    let padded = padding.x_padding_obfs_mode
        && matches!(
            padding.x_padding_placement,
            PaddingPlacement::Header | PaddingPlacement::QueryInHeader
        );
    if reserved
        || (padded && conflicts(padding.header()))
        || headers.is_some_and(|map| map.keys().any(|name| conflicts(name)))
    {
        return Err(invalid("conflicting XHTTP uplink header keys"));
    }
    Ok(())
}

pub(super) fn validate(
    metadata: XhttpMetadata<'_>,
    padding: &XhttpPadding,
    uplink: Option<&XhttpUplink>,
    custom: Option<&str>,
) -> io::Result<()> {
    let payload = uplink
        .filter(|u| {
            matches!(
                u.uplink_data_placement,
                UplinkPlacement::Cookie | UplinkPlacement::Auto
            )
        })
        .map(XhttpUplink::key);
    let mut keys = HashSet::new();
    // Even on downloads and streams, a sequence changes how the server classifies the request.
    for field in [metadata.session, metadata.sequence] {
        if field.placement == XhttpPlacement::Cookie {
            reserve(&mut keys, field.key, payload)?;
        }
    }
    if padding.x_padding_obfs_mode && padding.x_padding_placement == PaddingPlacement::Cookie {
        reserve(&mut keys, padding.key(), payload)?;
    }
    check_custom(custom.unwrap_or_default(), &keys, payload)
}

fn reserve<'a>(
    keys: &mut HashSet<&'a str>,
    name: &'a str,
    payload: Option<&str>,
) -> io::Result<()> {
    if is_chunk(name, payload) || !keys.insert(name) {
        return Err(invalid("conflicting XHTTP cookie keys"));
    }
    Ok(())
}

fn is_chunk(name: &str, payload: Option<&str>) -> bool {
    let Some((prefix, index)) = name.rsplit_once('_') else {
        return false;
    };
    Some(prefix) == payload && chunk_index(index)
}

fn chunk_index(index: &str) -> bool {
    !index.is_empty()
        && (index == "0" || !index.starts_with('0'))
        && index.bytes().all(|b| b.is_ascii_digit())
}

fn check_custom(value: &str, keys: &HashSet<&str>, payload: Option<&str>) -> io::Result<()> {
    if !value
        .bytes()
        .all(|byte| matches!(byte, b' '..=b'~' | b'\t'))
    {
        return Err(invalid("XHTTP Cookie must contain ASCII header text"));
    }
    for pair in value.split(';') {
        let Some((name, _)) = pair.trim().split_once('=') else {
            continue;
        };
        if keys.contains(name.trim()) || is_chunk(name.trim(), payload) {
            return Err(invalid(
                "configured Cookie conflicts with an XHTTP cookie key",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn profile() -> Value {
        json!({
            "protocol":{"type":"socks"}, "mode":"packet-up", "uplinkDataPlacement":"cookie",
            "sessionIDPlacement":"cookie", "seqPlacement":"cookie",
            "xPaddingPlacement":"cookie", "xPaddingObfsMode":true,
        })
    }

    fn client(value: Value) -> io::Result<()> {
        serde_json::from_value::<XhttpClientConfig>(value)
            .unwrap()
            .validate()
    }

    #[test]
    fn rejects_overlapping_cookie_names_on_both_peers() {
        for (field, key) in [
            ("sessionIDKey", "x_data_0"),
            ("seqKey", "x_data_11"),
            ("xPaddingKey", "x_data_2"),
            ("xPaddingKey", "x_session"),
            ("xPaddingKey", "x_seq"),
            ("seqKey", "x_session"),
        ] {
            let mut value = profile();
            value[field] = json!(key);
            assert!(client(value.clone()).is_err(), "{field}={key}");
            let server: XhttpServerConfig = serde_json::from_value(value).unwrap();
            assert!(server.validate().is_err(), "{field}={key}");
        }
    }

    #[test]
    fn rejects_chunk_header_collisions_on_both_peers() {
        let base = json!({
            "protocol":{"type":"socks"}, "mode":"packet-up", "uplinkDataPlacement":"header",
            "sessionIDPlacement":"header", "seqPlacement":"header",
            "xPaddingPlacement":"header", "xPaddingObfsMode":true,
        });
        for field in ["sessionIDKey", "seqKey", "xPaddingHeader"] {
            let mut value = base.clone();
            value[field] = json!("x-dAtA-0");
            assert!(client(value.clone()).is_err(), "{field}");
            let server: XhttpServerConfig = serde_json::from_value(value).unwrap();
            assert!(server.validate().is_err(), "{field}");
        }
        let mut value = base;
        value["headers"] = json!({"X-DATA-12":"custom"});
        assert!(client(value).is_err());
    }

    #[test]
    fn streams_reserve_metadata_but_not_payload_keys() {
        for mode in ["stream-one", "stream-up"] {
            let mut value = json!({
                "protocol":{"type":"socks"}, "mode":mode, "uplinkDataPlacement":"auto",
                "seqPlacement":"cookie", "headers":{"Cookie":"X-Data_0=a", "X-Data-0":"ok"}
            });
            client(value.clone()).unwrap();
            value["headers"]["Cookie"] = json!("x_seq=0");
            assert!(client(value).is_err());
        }
    }

    #[test]
    fn checks_custom_cookie_names_as_case_sensitive_tokens() {
        let mut value = profile();
        value["uplinkDataKey"] = json!("up_load");
        for bad in [
            "up_load_0=1",
            "a=1; up_load_123=bad",
            "x_session=s",
            "x_seq=0",
            "x_padding=p",
            "locale=тест",
        ] {
            value["headers"] = json!({"cOoKiE":bad});
            assert!(client(value.clone()).is_err(), "{bad}");
        }
        value["headers"] = json!({"Cookie":"up_load_01=a; UP_LOAD_0=b; x_data_0=c"});
        client(value).unwrap();
    }

    #[test]
    fn download_checks_inherited_cookie_unless_replaced() {
        let mut value = profile();
        value["headers"] = json!({"Cookie":"route=blue"});
        value["download_settings"] = json!({"address":"localhost:443","sessionIDKey":"route"});
        assert!(client(value.clone()).is_err());
        value["download_settings"]["headers"] = json!({"cookie":"x_seq=0"});
        assert!(client(value.clone()).is_err());
        value["download_settings"]["headers"] = json!({"cookie":"other=yes"});
        client(value).unwrap();
    }
}
