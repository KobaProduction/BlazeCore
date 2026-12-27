use super::super::json as response;
use super::*;
pub(super) async fn route(
    method: &Method,
    parts: &[String],
    query: &HashMap<String, String>,
    body: &[u8],
    state: &ApiState,
) -> Response<Body> {
    let parts: Vec<_> = parts.iter().map(String::as_str).collect();
    let Ok(generation) = state.runtime.generation() else {
        return error(StatusCode::SERVICE_UNAVAILABLE, "controller is not ready");
    };
    match (method, parts.as_slice()) {
        (&Method::GET, path) => get(path, query, &generation, state).await,
        (&Method::PUT, ["proxies", name]) => select(state, &generation, name, body, query).await,
        (&Method::DELETE, ["proxies", name]) => reset(&generation, name),
        (&Method::DELETE, ["connections"]) => {
            state.runtime.flows.cancel_all();
            no_content()
        }
        (&Method::DELETE, ["connections", id]) => {
            state.runtime.flows.cancel(id);
            no_content()
        }
        _ => unsupported(method, &parts),
    }
}

fn reset(generation: &Generation, name: &str) -> Response<Body> {
    if generation.catalog.nodes.contains_key(name) {
        error(StatusCode::BAD_REQUEST, "Selector reset is not supported")
    } else {
        error(StatusCode::NOT_FOUND, "Not found")
    }
}
fn unsupported(method: &Method, parts: &[&str]) -> Response<Body> {
    if excluded(method, parts) {
        error(
            StatusCode::NOT_IMPLEMENTED,
            "operation is not supported by BlazeCore",
        )
    } else {
        error(StatusCode::NOT_FOUND, "Not found")
    }
}
async fn get(
    parts: &[&str],
    query: &HashMap<String, String>,
    generation: &Generation,
    state: &ApiState,
) -> Response<Body> {
    match parts {
        ["proxies"] => response(StatusCode::OK, &dto::proxies(generation)),
        ["group"] => response(StatusCode::OK, &dto::groups(generation)),
        [kind @ ("proxies" | "group"), name] => proxy(generation, kind, name),
        [kind @ ("proxies" | "group"), name, "delay"] => {
            probe_delay(state, generation, *kind == "group", name, query).await
        }
        ["rules"] => response(
            StatusCode::OK,
            &RulesSnapshot::new(&generation.rules, generation.id),
        ),
        ["connections"] => connections(state).await,
        _ => metadata(parts),
    }
}
fn metadata(parts: &[&str]) -> Response<Body> {
    match parts {
        [] => response(StatusCode::OK, &json!({"hello":"blazecore"})),
        ["version"] => response(
            StatusCode::OK,
            &json!({"version":concat!("blazecore ",env!("CARGO_PKG_VERSION")),"meta":false}),
        ),
        ["outbound-capabilities"] => {
            response(StatusCode::OK, &crate::outbound_capabilities::snapshot())
        }
        ["configs"] => response(
            StatusCode::OK,
            &json!({"mode":"rule","mode-list":["rule"],"log-level":crate::control::logs::level_name(crate::logging::default_level())}),
        ),
        ["providers", "proxies" | "rules"] => response(StatusCode::OK, &json!({"providers":{}})),
        _ => unsupported(&Method::GET, parts),
    }
}
async fn connections(state: &ApiState) -> Response<Body> {
    match streams::connections(state).await {
        Ok(bytes) => Response::builder()
            .header("content-type", "application/json")
            .body(full(bytes))
            .unwrap(),
        Err(_) => error(
            StatusCode::INSUFFICIENT_STORAGE,
            "connection snapshot exceeds 32 MiB",
        ),
    }
}
fn proxy(generation: &Generation, kind: &str, name: &str) -> Response<Body> {
    if kind == "group"
        && !matches!(
            generation.catalog.nodes.get(name),
            Some(CatalogNode::Group { .. })
        )
    {
        return error(StatusCode::NOT_FOUND, "Not found");
    }
    match dto::proxy(generation, &generation.catalog.selection.snapshot(), name) {
        Some(value) => response(StatusCode::OK, &value),
        None => error(StatusCode::NOT_FOUND, "Not found"),
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    name: String,
}
async fn select(
    state: &ApiState,
    generation: &Generation,
    name: &str,
    body: &[u8],
    query: &HashMap<String, String>,
) -> Response<Body> {
    match generation.catalog.nodes.get(name) {
        None => return error(StatusCode::NOT_FOUND, "Not found"),
        Some(CatalogNode::Group {
            group_type: GroupType::Selector,
            ..
        }) => {}
        _ => return error(StatusCode::BAD_REQUEST, "Must be a Selector"),
    }
    let selection: Selection = match serde_json::from_slice(body) {
        Ok(selection) => selection,
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid selection body"),
    };
    let preserve = query.get("preserve").is_some_and(|v| v == "true");
    apply(state, generation.id, name, selection, preserve).await
}
async fn apply(
    state: &ApiState,
    id: u64,
    name: &str,
    selection: Selection,
    preserve: bool,
) -> Response<Body> {
    match state
        .runtime
        .select_with_policy(id, name.into(), selection.name, preserve)
        .await
    {
        Ok(()) => no_content(),
        Err(error_value) => io_error(error_value),
    }
}
