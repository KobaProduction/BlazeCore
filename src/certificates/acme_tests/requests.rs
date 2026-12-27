use super::*;
type Response = http::Response<Full<Bytes>>;
pub(super) fn response(
    state: &mut CaState,
    status: u16,
    body: impl Into<Bytes>,
    location: Option<String>,
) -> http::Response<Full<Bytes>> {
    let nonce = B64.encode(rand::random::<[u8; 24]>());
    state.nonces.insert(nonce.clone());
    let mut response = http::Response::builder()
        .status(status)
        .header("replay-nonce", nonce)
        .header("content-type", "application/json");
    if let Some(location) = location {
        response = response.header("location", location);
    }
    response.body(Full::new(body.into())).unwrap()
}
pub(super) async fn handle(
    request: http::Request<hyper::body::Incoming>,
    state: Arc<Mutex<CaState>>,
    fail: Arc<AtomicBool>,
) -> Result<http::Response<Full<Bytes>>, io::Error> {
    let path = request.uri().path().to_owned();
    if fail.load(Ordering::SeqCst) {
        return Ok(unavailable(&state));
    }
    if path == "/directory" {
        return Ok(directory(&state));
    }

    if path == "/nonce" {
        return Ok(nonce(&state));
    }
    if path.starts_with("/renewal/") {
        assert_eq!(request.method(), http::Method::GET);
        return Ok(renewal_info(&state).await);
    }
    let (jws, protected, payload) = read_post(request).await?;
    dispatch(&state, &path, &jws, &protected, &payload).await
}
fn nonce(state: &Mutex<CaState>) -> Response {
    let mut state = state.lock();
    let status = if state.behavior.nonce_failure {
        404
    } else {
        200
    };
    response(&mut state, status, Bytes::new(), None)
}
fn unavailable(state: &Mutex<CaState>) -> Response {
    let mut state = state.lock();
    let mut response = response(&mut state, 503, json!({"type":"urn:ietf:params:acme:error:serverInternal", "status":503, "detail":"fixture failure"}).to_string(), None);
    if let Some(delay) = state.behavior.failure_retry_after {
        response
            .headers_mut()
            .insert("retry-after", delay.to_string().parse().unwrap());
    }
    response
}
fn directory(state: &Mutex<CaState>) -> Response {
    let mut state = state.lock();
    let nonce_url = state
        .nonce_url
        .clone()
        .unwrap_or_else(|| format!("{}/nonce", state.base));
    let value = json!({"newNonce":nonce_url, "newAccount":format!("{}/account", state.base),
            "renewalInfo": state.behavior.ari_window.map(|_| format!("{}/renewal", state.base)),
            "newOrder":format!("{}/new-order", state.base), "meta":{"termsOfService":"https://ca.test/terms"}});
    response(&mut state, 200, value.to_string(), None)
}
async fn read_post(
    request: http::Request<hyper::body::Incoming>,
) -> io::Result<(Value, Value, Value)> {
    assert_eq!(request.method(), http::Method::POST);
    let bytes = Limited::new(request.into_body(), 64 * 1024)
        .collect()
        .await
        .map_err(io::Error::other)?
        .to_bytes();
    let jws: Value = serde_json::from_slice(&bytes).unwrap();
    let protected: Value =
        serde_json::from_slice(&B64.decode(jws["protected"].as_str().unwrap()).unwrap()).unwrap();
    let payload = B64.decode(jws["payload"].as_str().unwrap()).unwrap();
    let payload: Value = if payload.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&payload).unwrap()
    };
    Ok((jws, protected, payload))
}
async fn dispatch(
    state: &Arc<Mutex<CaState>>,
    path: &str,
    jws: &Value,
    protected: &Value,
    payload: &Value,
) -> io::Result<Response> {
    if let Some(response) =
        signed_request_response(&mut state.lock(), path, jws, protected, payload)
    {
        return Ok(response);
    }
    let (operation, id) = path.trim_start_matches('/').split_once('/').unwrap();
    let id: usize = id.parse().unwrap();
    if operation == "challenge" {
        return challenge_response(state, id).await;
    }
    Ok(order_response(
        &mut state.lock(),
        path,
        operation,
        id,
        payload,
    ))
}
async fn renewal_info(state: &Mutex<CaState>) -> http::Response<Full<Bytes>> {
    let stalled = {
        let mut state = state.lock();
        state.ari_requests += 1;
        state.behavior.ari_stall
    };
    if stalled {
        std::future::pending::<()>().await;
    }
    let mut state = state.lock();
    let (status, value) = renewal_body(&state);
    let mut response = response(&mut state, status, value.to_string(), None);
    response.headers_mut().insert(
        "retry-after",
        state.behavior.ari_retry_after.to_string().parse().unwrap(),
    );
    response
}
fn renewal_body(state: &CaState) -> (u16, Value) {
    if state.behavior.ari_failure {
        (
            503,
            json!({"type":"urn:ietf:params:acme:error:serverInternal", "status":503}),
        )
    } else {
        let (start, end) = state.behavior.ari_window.unwrap();
        (
            200,
            json!({"suggestedWindow": {
                "start": chrono::DateTime::from_timestamp(start, 0).unwrap().to_rfc3339(),
                "end": chrono::DateTime::from_timestamp(end, 0).unwrap().to_rfc3339()
            }}),
        )
    }
}
fn signed_request_response(
    state: &mut CaState,
    path: &str,
    jws: &Value,
    protected: &Value,
    payload: &Value,
) -> Option<http::Response<Full<Bytes>>> {
    verify_signed_request(state, path, jws, protected);
    if path == "/account" {
        return Some(register(state, protected, payload));
    }
    assert_eq!(protected["kid"], format!("{}/account", state.base));
    if state.behavior.fail_state_sync_on == Some(path) {
        state.behavior.fail_state_sync_on = None;
        FAIL_STATE_SYNC.set(true);
    }
    if state.behavior.bad_nonces > 0 {
        return Some(bad_nonce(state));
    }
    (path == "/new-order").then(|| new_order(state, payload))
}
fn register(state: &mut CaState, protected: &Value, payload: &Value) -> Response {
    if protected.get("jwk").is_some() {
        assert_eq!(payload["termsOfServiceAgreed"], true);
        if state.jwk.is_none() {
            state.accounts += 1;
        }
        state.jwk = Some(protected["jwk"].clone());
    }
    let location = format!("{}/account", state.base);
    response(
        state,
        200,
        json!({"status":"valid"}).to_string(),
        Some(location),
    )
}
fn bad_nonce(state: &mut CaState) -> Response {
    state.behavior.bad_nonces -= 1;
    let mut response = response(
        state,
        400,
        json!({"type":"urn:ietf:params:acme:error:badNonce"}).to_string(),
        None,
    );
    response
        .headers_mut()
        .insert("retry-after", "900".parse().unwrap());
    response
}
fn new_order(state: &mut CaState, payload: &Value) -> Response {
    assert_eq!(
        payload["identifiers"],
        json!([{"type":"dns", "value":"proxy.test"}])
    );
    let id = state.orders.len();
    state.orders.push(Order {
        status: "pending",
        challenge_status: "pending",
        token: B64.encode(rand::random::<[u8; 24]>()),
        certificate: None,
    });
    let order = order_json(state, id).to_string();
    let location = format!("{}/order/{id}", state.base);
    let response = response(state, 201, order, Some(location));
    retry_after(response, state.behavior.new_order_retry_after)
}
fn retry_after(mut response: Response, delay: Option<u64>) -> Response {
    if let Some(delay) = delay {
        response
            .headers_mut()
            .insert("retry-after", delay.to_string().parse().unwrap());
    }
    response
}
fn verify_signed_request(state: &mut CaState, path: &str, jws: &Value, protected: &Value) {
    assert_eq!(protected["url"], format!("{}{path}", state.base));
    assert_eq!(protected["alg"], "ES256");
    assert!(
        state.nonces.remove(protected["nonce"].as_str().unwrap()),
        "nonce replay"
    );
    let jwk = protected.get("jwk").or(state.jwk.as_ref()).unwrap();
    verify_signature(jwk, jws)
}
fn verify_signature(jwk: &Value, jws: &Value) {
    let mut key = vec![4];
    key.extend(B64.decode(jwk["x"].as_str().unwrap()).unwrap());
    key.extend(B64.decode(jwk["y"].as_str().unwrap()).unwrap());
    let signature = B64.decode(jws["signature"].as_str().unwrap()).unwrap();
    aws_lc_rs::signature::UnparsedPublicKey::new(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED,
        key,
    )
    .verify(
        format!(
            "{}.{}",
            jws["protected"].as_str().unwrap(),
            jws["payload"].as_str().unwrap()
        )
        .as_bytes(),
        &signature,
    )
    .unwrap();
}

async fn challenge_response(
    state: &Arc<Mutex<CaState>>,
    id: usize,
) -> io::Result<http::Response<Full<Bytes>>> {
    let (deferred, stalled) = start_challenge(state, id);
    if stalled {
        std::future::pending::<()>().await;
    }
    if !deferred {
        validate_challenge(state, id).await?;
    }
    let mut state = state.lock();
    let value = json!({"type":state.kind, "url":format!("{}/challenge/{id}", state.base),
        "token":state.orders[id].token, "status":if deferred {"processing"} else {"valid"}});
    let reply = response(&mut state, 200, value.to_string(), None);
    Ok(retry_after(reply, state.behavior.challenge_retry_after))
}
fn start_challenge(state: &Mutex<CaState>, id: usize) -> (bool, bool) {
    let mut state = state.lock();
    assert_eq!(
        state.orders[id].challenge_status, "pending",
        "processing challenges must not be resubmitted"
    );
    state.orders[id].challenge_status = "processing";
    state.challenge_requests += 1;
    (
        state.behavior.defer_validation,
        state.behavior.challenge_stall,
    )
}
