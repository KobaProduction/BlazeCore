use super::*;
pub(super) fn order_json(state: &CaState, id: usize) -> Value {
    let order = &state.orders[id];
    json!({"status": order.status, "identifiers": [{"type":"dns", "value":"proxy.test"}],
        "authorizations":[format!("{}/auth/{id}", state.base)], "finalize":format!("{}/finalize/{id}", state.base),
        "certificate": order.certificate.as_ref().map(|_| format!("{}/certificate/{id}", state.base))})
}
pub(super) fn order_response(
    state: &mut CaState,
    path: &str,
    operation: &str,
    id: usize,
    payload: &Value,
) -> http::Response<Full<Bytes>> {
    let value = match operation {
        "order" => {
            return poll(state, id);
        }
        "auth" => authorization_json(state, id),
        "finalize" => {
            assert_eq!(state.orders[id].status, "ready");
            finalize_order(state, id, payload);
            order_json(state, id)
        }
        "certificate" => {
            let cert = state.orders[id].certificate.clone().unwrap();
            return response(state, 200, cert, None);
        }
        _ => panic!("unexpected fixture path: {path}"),
    };
    respond(state, value, operation)
}
fn poll(state: &mut CaState, id: usize) -> http::Response<Full<Bytes>> {
    state.order_requests += 1;
    if let Some(status) = state.behavior.missing_order_status {
        return absent(state, status);
    }
    if state.behavior.invalidate_on_poll {
        state.orders[id].status = "invalid";
        state.orders[id].challenge_status = "invalid";
    }
    let value = order_json(state, id);
    respond(state, value, "order")
}
fn absent(state: &mut CaState, status: u16) -> http::Response<Full<Bytes>> {
    let mut response = response(
        state,
        status,
        json!({"type":"urn:ietf:params:acme:error:malformed", "detail":"order absent"}).to_string(),
        None,
    );
    if let Some(delay) = state.behavior.order_retry_after {
        response
            .headers_mut()
            .insert("retry-after", delay.to_string().parse().unwrap());
    }
    response
}
fn respond(state: &mut CaState, value: Value, operation: &str) -> http::Response<Full<Bytes>> {
    let mut response = response(state, 200, value.to_string(), None);
    let retry_after = match operation {
        "order" => state.behavior.order_retry_after,
        "finalize" => state.behavior.finalize_retry_after,
        "auth" => state.behavior.authorization_retry_after,
        _ => None,
    };
    if let Some(delay) = retry_after {
        response
            .headers_mut()
            .insert("retry-after", delay.to_string().parse().unwrap());
    }
    response
}

fn authorization_json(state: &CaState, id: usize) -> Value {
    json!({"identifier":{"type":"dns", "value":"proxy.test"},
            "status": if state.behavior.invalid_authorization || state.orders[id].status == "invalid" {"invalid"} else if state.orders[id].status == "pending" {"pending"} else {"valid"},
            "challenges":[{"type":state.kind, "url":format!("{}/challenge/{id}", state.base),
                "token":state.orders[id].token, "status":state.orders[id].challenge_status,
                "error": if state.behavior.invalid_authorization || state.orders[id].challenge_status == "invalid" {
                    Some(json!({"type":"urn:ietf:params:acme:error:connection", "detail":"PRIVATE VALIDATION DATA"}))
                } else { None }}]})
}

fn finalize_order(state: &mut CaState, id: usize, payload: &Value) {
    let csr = B64.decode(payload["csr"].as_str().unwrap()).unwrap();
    let mut csr = rcgen::CertificateSigningRequestParams::from_der(&csr.into()).unwrap();
    assert_eq!(
        csr.params.subject_alt_names,
        [rcgen::SanType::DnsName("proxy.test".try_into().unwrap())]
    );
    csr.params.serial_number = Some((id as u64 + 1).into());
    csr.params.use_authority_key_identifier_extension = true;
    let cert = csr.signed_by(&state.issuer).unwrap();
    state.orders[id].certificate = Some(format!("{}{}", cert.pem(), state.issuer.pem()));
    state.orders[id].status = if state.behavior.order_retry_after.is_some()
        || state.behavior.finalize_retry_after.is_some()
    {
        "processing"
    } else {
        "valid"
    };
    break_state(state);
}
fn break_state(state: &mut CaState) {
    if let Some(directory) = state.behavior.break_state.take() {
        std::fs::rename(directory.join("state.json"), directory.join("state.before")).unwrap();
        std::fs::create_dir(directory.join("state.json")).unwrap();
    }
}
