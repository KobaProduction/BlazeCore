//! Only reachable through the authenticated local management dispatch.
use super::{Body, error, json};
use crate::traffic::query::{Page, Query};
use crate::{control::runtime::ControlRuntime, inbound_access::InboundAccess};
use hyper::{Method, Response, StatusCode};
use serde::Serialize;

pub(super) const MAX_PAGE: usize = 1024;

#[derive(Serialize)]
struct Snapshot<'a> {
    epoch: &'a str,
    generation: u64,
    #[serde(flatten)]
    page: Page,
}

pub(super) async fn route(
    method: &Method,
    runtime: &ControlRuntime,
    access: &InboundAccess,
    body: &[u8],
) -> Response<Body> {
    let query = match *method {
        Method::GET if body.is_empty() => Some(Query::default()),
        Method::POST => serde_json::from_slice(body).ok(),
        Method::GET => None,
        _ => return error(StatusCode::METHOD_NOT_ALLOWED, "use GET or POST"),
    };
    let Some(query) = query.filter(valid) else {
        return error(StatusCode::BAD_REQUEST, "invalid traffic query");
    };
    let Ok(generation) = runtime.with_ready_generation(None, |active| active.id) else {
        return unavailable();
    };
    if stale(&query, access.epoch(), generation) {
        return conflict();
    }
    collect(runtime, access, generation, query).await
}

fn stale(query: &Query, current: &str, generation: u64) -> bool {
    query.epoch.as_deref().is_some_and(|epoch| epoch != current)
        || query.generation.is_some_and(|id| id != generation)
}

fn valid(query: &Query) -> bool {
    query
        .limit
        .is_none_or(|limit| (1..=MAX_PAGE).contains(&limit))
        && (query.after == 0 || query.epoch.is_some() && query.generation.is_some())
}

async fn collect(
    runtime: &ControlRuntime,
    access: &InboundAccess,
    generation: u64,
    query: Query,
) -> Response<Body> {
    let Ok(permit) = access.traffic.readers.clone().try_acquire_owned() else {
        return unavailable();
    };
    let registry = access.traffic.clone();
    let result = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        registry.query(&query)
    })
    .await;
    let Ok(page) = result else {
        return unavailable();
    };
    match runtime.with_ready_generation(Some(generation), |_| ()) {
        Ok(()) => snapshot(access.epoch(), generation, page),
        Err(_) => conflict(),
    }
}

fn snapshot(epoch: &str, generation: u64, page: Page) -> Response<Body> {
    json(
        StatusCode::OK,
        &Snapshot {
            epoch,
            generation,
            page,
        },
    )
}

fn conflict() -> Response<Body> {
    error(StatusCode::CONFLICT, "traffic epoch or generation changed")
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    epoch: String,
    generation: u64,
    #[serde(deserialize_with = "serde::Deserialize::deserialize")]
    subject_id: Option<String>,
}

pub(super) fn shared(
    method: &Method,
    tag: &str,
    runtime: &ControlRuntime,
    access: &InboundAccess,
    body: &[u8],
) -> Response<Body> {
    if *method != Method::PUT {
        return error(StatusCode::METHOD_NOT_ALLOWED, "use PUT");
    }
    let Ok(input) = serde_json::from_slice::<Binding>(body) else {
        return error(StatusCode::BAD_REQUEST, "invalid binding");
    };
    if input.epoch != access.epoch() {
        return conflict();
    }
    if !input
        .subject_id
        .as_deref()
        .is_none_or(crate::traffic::valid_id)
    {
        return error(StatusCode::BAD_REQUEST, "invalid subject");
    }
    apply_binding(tag, input, runtime, access)
}

fn apply_binding(
    tag: &str,
    input: Binding,
    runtime: &ControlRuntime,
    access: &InboundAccess,
) -> Response<Body> {
    runtime.with_ready_generation(Some(input.generation), |active| {
        if !active.shared_inbounds.contains(tag) {
            return error(StatusCode::NOT_FOUND, "shared inbound not found");
        }
        access.traffic.bind(active.id, tag, input.subject_id.clone());
        json(StatusCode::OK, &serde_json::json!({"subject_id":input.subject_id,"generation":active.id,"epoch":input.epoch}))
    }).unwrap_or_else(|_| conflict())
}

fn unavailable() -> Response<Body> {
    error(
        StatusCode::SERVICE_UNAVAILABLE,
        "traffic snapshot unavailable",
    )
}
