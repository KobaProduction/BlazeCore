use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::body::Body as _;
use hyper::header::{HeaderValue, WWW_AUTHENTICATE};
use hyper::{Method, Request, Response, StatusCode, body::Incoming};
use serde_json::json;
use tokio_util::sync::CancellationToken;

use super::{ApiState, Body, auth, dto, error, full, no_content, probes, streams};
use crate::config::{ClashApiConfig, GroupType};
use crate::control::{catalog::CatalogNode, rules::RulesSnapshot, runtime::Generation};

pub async fn serve(
    mut request: Request<Incoming>,
    config: Arc<ClashApiConfig>,
    state: Arc<ApiState>,
    connection: CancellationToken,
    connection_permit: Arc<tokio::sync::OwnedSemaphorePermit>,
) -> Result<Response<Body>, Infallible> {
    let (mut response, origin) = match auth::origin(&request, &config) {
        Err(status) => (error(status, "Origin is not allowed"), None),
        Ok(origin) => {
            let response = if request.method() == Method::OPTIONS {
                preflight(&request, &config)
            } else {
                dispatch(&mut request, &config, &state, connection, connection_permit).await
            };
            (response, origin)
        }
    };
    finish(&request, &mut response, origin);
    Ok(response)
}

fn finish(request: &Request<Incoming>, response: &mut Response<Body>, origin: Option<String>) {
    auth::cors(response.headers_mut(), origin.as_deref());
    if response.status().is_client_error()
        || response.status().is_server_error()
        || request.method() == Method::OPTIONS
    {
        response
            .headers_mut()
            .insert("connection", "close".parse().unwrap());
    }
}

fn preflight<B>(request: &Request<B>, config: &ClashApiConfig) -> Response<Body> {
    if let Err(status) = auth::preflight(request, config) {
        return error(status, "CORS preflight rejected");
    }
    let mut response = no_content();
    preflight_headers(&mut response);
    if config.allow_private_network {
        response.headers_mut().insert(
            "access-control-allow-private-network",
            "true".parse().unwrap(),
        );
    }
    response
}

fn preflight_headers(response: &mut Response<Body>) {
    response.headers_mut().insert(
        "access-control-allow-methods",
        "GET, POST, PUT, PATCH, DELETE".parse().unwrap(),
    );
    response.headers_mut().insert(
        "access-control-allow-headers",
        "Authorization, Content-Type".parse().unwrap(),
    );
    response
        .headers_mut()
        .insert("access-control-max-age", "300".parse().unwrap());
}

mod dispatch;
use dispatch::dispatch;

fn management_write_slot(
    state: &ApiState,
    inbound_write: bool,
) -> Result<Option<tokio::sync::SemaphorePermit<'_>>, tokio::sync::TryAcquireError> {
    if inbound_write && let Some(management) = &state.management {
        return management.inbound_writes.try_acquire().map(Some);
    }
    Ok(None)
}

async fn read_body(
    body: &mut Incoming,
    inbound_write: bool,
) -> Result<bytes::Bytes, (StatusCode, &'static str)> {
    let (limit, limit_message) = limit(inbound_write);
    let too_large = (StatusCode::PAYLOAD_TOO_LARGE, limit_message);
    if body.size_hint().lower() > limit as u64 {
        return Err(too_large);
    }
    match tokio::time::timeout(
        Duration::from_secs(10),
        http_body_util::Limited::new(body, limit).collect(),
    )
    .await
    {
        Ok(Ok(body)) => Ok(body.to_bytes()),
        Err(_) => Err((
            StatusCode::REQUEST_TIMEOUT,
            "request body deadline exceeded",
        )),
        Ok(Err(_)) => Err(too_large),
    }
}

fn limit(inbound_write: bool) -> (usize, &'static str) {
    if inbound_write {
        (
            4 * 1024 * 1024,
            "request body exceeds 4 MiB or is incomplete",
        )
    } else {
        (64 * 1024, "request body exceeds 64 KiB or is incomplete")
    }
}

fn segments(path: &str) -> Result<Vec<String>, ()> {
    let path = path.trim_end_matches('/');
    if path.is_empty() {
        return Ok(Vec::new());
    }
    path.strip_prefix('/')
        .ok_or(())?
        .split('/')
        .map(|part| {
            percent_encoding::percent_decode_str(part)
                .decode_utf8()
                .map(|value| value.into_owned())
                .map_err(|_| ())
        })
        .collect()
}

mod routes;
use routes::route;

async fn probe_delay(
    state: &ApiState,
    generation: &Generation,
    group: bool,
    name: &str,
    query: &HashMap<String, String>,
) -> Response<Body> {
    let Some(node) = generation.catalog.nodes.get(name) else {
        return error(StatusCode::NOT_FOUND, "Not found");
    };
    let query = match probes::ProbeQuery::parse(query, group) {
        Ok(query) => query,
        Err(error_value) => return io_error(error_value),
    };
    if group {
        group_delay(state, generation, node, &query).await
    } else {
        member_delay(state, generation, name, &query).await
    }
}

async fn group_delay(
    state: &ApiState,
    generation: &Generation,
    node: &CatalogNode,
    query: &probes::ProbeQuery,
) -> Response<Body> {
    let CatalogNode::Group { members, .. } = node else {
        return error(StatusCode::NOT_FOUND, "Not found");
    };
    if members.len() > 1024 {
        return error(StatusCode::BAD_REQUEST, "group exceeds probe member limit");
    }
    match probes::probe_group(&state.runtime, generation, members, query).await {
        Ok(successes) => super::json(StatusCode::OK, &successes),
        Err(error_value) => io_error(error_value),
    }
}

async fn member_delay(
    state: &ApiState,
    generation: &Generation,
    name: &str,
    query: &probes::ProbeQuery,
) -> Response<Body> {
    match probes::probe(&state.runtime, generation, name, query).await {
        Ok(delay) => super::json(StatusCode::OK, &json!({"delay":delay})),
        Err(error_value) if error_value.kind() == std::io::ErrorKind::TimedOut => {
            error(StatusCode::GATEWAY_TIMEOUT, "Timeout")
        }
        Err(_) => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "delay test failed or unavailable",
        ),
    }
}
fn excluded(method: &Method, path: &[&str]) -> bool {
    matches!(
        (method, path),
        (&Method::PATCH | &Method::PUT, ["configs"])
            | (&Method::POST, ["configs", "geo"])
            | (&Method::PATCH, ["rules", "disable"])
            | (&Method::GET, ["dns", "query"])
            | (&Method::POST, ["cache", "dns" | "fakeip", "flush"])
            | (
                &Method::GET | &Method::PUT | &Method::DELETE,
                ["storage", _]
            )
            | (&Method::POST, ["restart" | "upgrade"])
            | (&Method::POST, ["upgrade", "ui" | "geo"])
            | (&Method::PUT, ["providers", "rules" | "proxies", _])
            | (&Method::GET, ["providers", "proxies", _, "healthcheck"])
            | (&Method::GET, ["providers", "proxies", _, _, "healthcheck"])
    )
}

fn io_error(error_value: std::io::Error) -> Response<Body> {
    let status = match error_value.kind() {
        std::io::ErrorKind::InvalidInput => StatusCode::BAD_REQUEST,
        std::io::ErrorKind::NotFound => StatusCode::NOT_FOUND,
        std::io::ErrorKind::WouldBlock => StatusCode::SERVICE_UNAVAILABLE,
        std::io::ErrorKind::TimedOut => StatusCode::GATEWAY_TIMEOUT,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    error(status, &error_value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_network_preflight_requires_explicit_permission() {
        let mut config: ClashApiConfig = serde_json::from_str(
            r#"{"clash_api_address":"127.0.0.1:9090","secret":"test","cors_origins":["https://dashboard.example"]}"#,
        ).unwrap();
        let request = private_request();
        assert!(!config.allow_private_network);
        let response = preflight(&request, &config);
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            !response
                .headers()
                .contains_key("access-control-allow-private-network")
        );
        config.allow_private_network = true;
        let response = preflight(&request, &config);
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            response.headers()["access-control-allow-private-network"],
            "true"
        );
    }

    fn private_request() -> Request<()> {
        Request::builder()
            .method(Method::OPTIONS)
            .uri("/proxies")
            .header("origin", "https://dashboard.example")
            .header("access-control-request-method", "GET")
            .header("access-control-request-private-network", "true")
            .body(())
            .unwrap()
    }
}
