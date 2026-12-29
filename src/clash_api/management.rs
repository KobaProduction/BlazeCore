use std::sync::Arc;
use std::time::Duration;

use hyper::{Method, Response, StatusCode};
use serde::Deserialize;
use serde_json::json as value;
use tokio::sync::{Semaphore, mpsc, oneshot};

use super::{ApiState, Body, error, inbound_access::scoped_route, json};
use crate::config::{BindLocation, ClashApiConfig};
use crate::inbound_access::InboundAccess;
use crate::process::reload_requests::{Change, Mode, Operation, Outcome, Request as ReloadRequest};

pub(super) struct Management {
    pub access: Arc<InboundAccess>,
    pub reload: mpsc::Sender<ReloadRequest>,
    pub inbound_writes: Semaphore,
}

pub(super) enum AccessEndpoint {
    Traffic,
    Shared(String),
    Inbound(Option<String>),
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux")),
        any(feature = "wireguard", feature = "amneziawg")
    ))]
    Wireguard(Option<String>),
}

pub(super) enum Endpoint {
    Access(AccessEndpoint),
    Runtime,
    Reload,
    EditConfig,
    Probe,
    Capabilities,
    ConfigAction(Action),
}

pub(super) enum Action {
    Validate,
    Preview,
    Revert,
    Rollback,
    Save,
}

impl Endpoint {
    pub(super) fn inbound_write(&self, method: &Method, config: &ClashApiConfig) -> bool {
        let mutating = match self {
            Self::Access(endpoint) => endpoint.supports_mutation(),
            Self::ConfigAction(_) => true,
            _ => false,
        };
        (mutating && method == Method::POST
            || matches!(self, Self::EditConfig) && method == Method::PUT)
            && config.management_api
            && matches!(config.bind, BindLocation::Path(_))
    }

    pub(super) fn from_path(parts: &[String]) -> Option<Self> {
        let [version, name, tail @ ..] = parts else {
            return None;
        };
        if version != "v1" {
            return None;
        }
        if name == "runtime" {
            return Self::runtime_path(tail);
        }
        AccessEndpoint::from_path(name, tail).map(Self::Access)
    }

    fn runtime_path(path: &[String]) -> Option<Self> {
        match path {
            [] => Some(Self::Runtime),
            [action] => match action.as_str() {
                "capabilities" => Some(Self::Capabilities),
                "reload" => Some(Self::Reload),
                "config" => Some(Self::EditConfig),
                "probe" => Some(Self::Probe),
                _ => None,
            },
            [config, action] if config == "config" => Self::config_path(action),
            _ => None,
        }
    }
    fn config_path(action: &str) -> Option<Self> {
        let action = match action {
            "preview" => Action::Preview,
            "validate" => Action::Validate,
            "rollback" => Action::Rollback,
            "revert" => Action::Revert,
            "save" => Action::Save,
            _ => return None,
        };
        Some(Self::ConfigAction(action))
    }

    pub(super) async fn handle(
        self,
        method: &Method,
        has_origin: bool,
        config: &ClashApiConfig,
        state: &ApiState,
        body: &[u8],
    ) -> Response<Body> {
        let Some(management) = state.management.as_ref() else {
            return error(StatusCode::NOT_FOUND, "Not found");
        };
        if !config.management_api || !matches!(config.bind, BindLocation::Path(_)) {
            return error(StatusCode::NOT_FOUND, "Not found");
        }
        if has_origin {
            return error(StatusCode::FORBIDDEN, "browser requests are not supported");
        }
        let mut response = self.route(method, state, management, body).await;
        response.headers_mut().insert(
            hyper::header::CACHE_CONTROL,
            hyper::header::HeaderValue::from_static("no-store"),
        );
        response
    }

    async fn probe(state: &ApiState, body: &[u8]) -> Response<Body> {
        let Ok(_permit) = state.runtime.probes.acquire().await else {
            return error(StatusCode::SERVICE_UNAVAILABLE, "probe stopped");
        };
        let Ok(active) = state.runtime.generation() else {
            return error(StatusCode::SERVICE_UNAVAILABLE, "session stopped");
        };
        json(
            StatusCode::OK,
            &active.probes.profile(&active.catalog, body).await,
        )
    }

    async fn route(
        self,
        method: &Method,
        state: &ApiState,
        management: &Management,
        body: &[u8],
    ) -> Response<Body> {
        let (generation, ready) = state.runtime.readiness();
        if self.wrong_method(method) {
            return error(StatusCode::METHOD_NOT_ALLOWED, "use POST");
        }
        match self {
            Self::Runtime => Self::readiness(method, state, management, generation, ready),
            Self::Capabilities => Self::capabilities(method, state),
            _ if !ready => error(StatusCode::SERVICE_UNAVAILABLE, "controller is not ready"),
            Self::Access(endpoint) => endpoint.route(method, state, management, body).await,
            Self::Reload => management.reload(body).await,
            Self::Probe => Self::probe(state, body).await,
            Self::EditConfig => management.edit(method, body, generation).await,
            Self::ConfigAction(action) => action.execute(management, body).await,
        }
    }
    fn wrong_method(&self, method: &Method) -> bool {
        method != Method::POST && matches!(self, Self::Reload | Self::Probe | Self::ConfigAction(_))
    }
    fn readiness(
        method: &Method,
        state: &ApiState,
        management: &Management,
        generation: Option<u64>,
        ready: bool,
    ) -> Response<Body> {
        if method != Method::GET {
            return error(StatusCode::METHOD_NOT_ALLOWED, "use GET");
        }
        json(
            if ready {
                StatusCode::OK
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            },
            &value!({"epoch":management.access.epoch(), "generation":generation, "ready":ready, "anti_dpi_failures":state.runtime.flows.anti_dpi_failures()}),
        )
    }
    fn capabilities(method: &Method, state: &ApiState) -> Response<Body> {
        if method != Method::GET {
            return error(StatusCode::METHOD_NOT_ALLOWED, "use GET");
        }
        json(StatusCode::OK, &runtime_capabilities(&state.runtime))
    }
}

impl AccessEndpoint {
    fn from_path(name: &str, tail: &[String]) -> Option<Self> {
        if let [tag, action] = tail
            && name == "inbound-access"
            && action == "subject"
        {
            return Some(Self::Shared(tag.clone()));
        }
        if tail.len() > 1 {
            return None;
        }
        match name {
            "traffic" if tail.is_empty() => Some(Self::Traffic),
            "inbound-access" => Some(Self::Inbound(tail.first().cloned())),
            #[cfg(all(
                any(unix, windows),
                any(feature = "flow-stack", not(target_os = "linux")),
                any(feature = "wireguard", feature = "amneziawg")
            ))]
            "wireguard-peers" => Some(Self::Wireguard(tail.first().cloned())),
            _ => None,
        }
    }

    fn supports_mutation(&self) -> bool {
        match self {
            Self::Traffic | Self::Shared(_) => false,
            Self::Inbound(_) => true,
            #[cfg(all(
                any(unix, windows),
                any(feature = "flow-stack", not(target_os = "linux")),
                any(feature = "wireguard", feature = "amneziawg")
            ))]
            Self::Wireguard(id) => id.is_some(),
        }
    }

    async fn route(
        self,
        method: &Method,
        state: &ApiState,
        management: &Management,
        body: &[u8],
    ) -> Response<Body> {
        let runtime = &state.runtime;
        let access = &management.access;
        match self {
            Self::Shared(tag) => super::traffic::shared(method, &tag, runtime, access, body),
            Self::Traffic => super::traffic::route(method, runtime, access, body).await,
            Self::Inbound(None) => super::inbound_access::route(method, access, body),
            Self::Inbound(Some(tag)) => scoped_route(method, &tag, runtime, body),
            #[cfg(all(
                any(unix, windows),
                any(feature = "flow-stack", not(target_os = "linux")),
                any(feature = "wireguard", feature = "amneziawg")
            ))]
            Self::Wireguard(id) => {
                let epoch = access.epoch();
                super::wireguard::route(method, id.as_deref(), runtime, epoch, body).await
            }
        }
    }
}

fn config_capabilities() -> serde_json::Value {
    value!({
        "replace":true,"patch":true,"preview":true,"validate":true,"rollback":true,"revert":true,
        "save":"single_plain_file","max_config_request_bytes":4194304,"max_patch_bytes":65536,
        "preserves_tun":cfg!(any(feature = "flow-stack", not(target_os = "linux"))),
        "tun_stacks":["flow"],"selective_flow_close":false
    })
}

fn add_observation_capabilities(capabilities: &mut serde_json::Value) {
    capabilities["log_channels"] = value!(1);
    capabilities["traffic_stats"] = value!(1);
    capabilities["shared_inbound_subject"] = value!(1);
    capabilities["traffic_max_series"] = value!(crate::traffic::MAX_SERIES);
    capabilities["traffic_max_page"] = value!(super::traffic::MAX_PAGE);
}

fn runtime_capabilities(runtime: &crate::control::runtime::ControlRuntime) -> serde_json::Value {
    let mut capabilities = config_capabilities();
    add_observation_capabilities(&mut capabilities);
    if runtime
        .with_ready_generation(None, |active| active.has_scoped_inbound_access())
        .unwrap_or(false)
    {
        capabilities["scoped_inbound_access"] = value!(1);
    }
    #[cfg(all(
        any(unix, windows),
        any(feature = "flow-stack", not(target_os = "linux")),
        any(feature = "wireguard", feature = "amneziawg")
    ))]
    if super::wireguard::available(runtime) {
        capabilities["wireguard_peers"] = value!(1);
    }
    capabilities
}

impl Action {
    async fn execute(self, management: &Management, body: &[u8]) -> Response<Body> {
        match self {
            Self::Preview => management.change(body, Mode::Preview, None).await,
            Self::Validate => management.change(body, Mode::Validate, None).await,
            action => management.restore(body, action).await,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reload {
    epoch: String,
    generation: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditConfig {
    flow_policy: Option<crate::config::runtime_change::FlowPolicy>,
    epoch: String,
    generation: u64,
    changes: Option<Vec<crate::config::runtime_edit::Edit>>,
    config: Option<serde_json::Value>,
}

impl Management {
    async fn edit(&self, method: &Method, body: &[u8], generation: Option<u64>) -> Response<Body> {
        match *method {
            Method::GET => {
                self.apply(
                    self.access.epoch().to_string(),
                    generation.unwrap_or_default(),
                    Operation::Inspect,
                )
                .await
            }
            Method::PATCH | Method::PUT => self.change(body, Mode::Apply, Some(method)).await,
            _ => error(StatusCode::METHOD_NOT_ALLOWED, "use GET, PATCH or PUT"),
        }
    }
    async fn reload(&self, body: &[u8]) -> Response<Body> {
        let Ok(request) = serde_json::from_slice::<Reload>(body) else {
            return error(StatusCode::BAD_REQUEST, "invalid config reload request");
        };
        self.apply(request.epoch, request.generation, Operation::Files)
            .await
    }

    async fn restore(&self, body: &[u8], action: Action) -> Response<Body> {
        let Some(request) = crate::config::runtime_edit::decode_request::<Reload>(body) else {
            return error(StatusCode::BAD_REQUEST, "invalid restore request");
        };
        let operation = match action {
            Action::Save => Operation::Save,
            Action::Rollback => Operation::Change(Change::Rollback, Mode::Apply),
            Action::Revert => Operation::Change(Change::Revert, Mode::Apply),
            _ => return error(StatusCode::BAD_REQUEST, "invalid restore action"),
        };
        self.apply(request.epoch, request.generation, operation)
            .await
    }

    async fn change(&self, body: &[u8], mode: Mode, method: Option<&Method>) -> Response<Body> {
        let Some(request) = crate::config::runtime_edit::decode_request::<EditConfig>(body) else {
            return error(StatusCode::BAD_REQUEST, "invalid config edit request");
        };
        let mode = match (mode, request.flow_policy) {
            (Mode::Apply, Some(policy)) => Mode::Switch(policy),
            (mode, None) => mode,
            _ => return error(StatusCode::BAD_REQUEST, "expected apply"),
        };
        let change = match (request.changes, request.config) {
            (Some(edits), None) if method != Some(&Method::PUT) => Change::Patch(edits),
            (None, Some(doc)) if doc.is_object() && method != Some(&Method::PATCH) => {
                Change::Replace(doc)
            }
            _ => return error(StatusCode::BAD_REQUEST, "expected one config or changes"),
        };
        let operation = Operation::Change(change, mode);
        self.apply(request.epoch, request.generation, operation)
            .await
    }

    async fn apply(
        &self,
        epoch: String,
        expected_generation: u64,
        operation: Operation,
    ) -> Response<Body> {
        if self.access.epoch() != epoch {
            return error(StatusCode::CONFLICT, "runtime epoch changed");
        }
        let (reply, result) = oneshot::channel();
        let request = ReloadRequest {
            expected_generation,
            operation,
            reply,
        };
        if self.reload.try_send(request).is_err() {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "config reload queue is unavailable",
            );
        }
        Self::outcome(epoch, expected_generation, result).await
    }
    async fn outcome(
        epoch: String,
        expected_generation: u64,
        result: oneshot::Receiver<Outcome>,
    ) -> Response<Body> {
        match tokio::time::timeout(Duration::from_secs(30), result).await {
            Ok(Ok(outcome)) => response(epoch, expected_generation, outcome),
            Ok(Err(_)) => error(StatusCode::SERVICE_UNAVAILABLE, "config reload interrupted"),
            Err(_) => error(
                StatusCode::GATEWAY_TIMEOUT,
                "config reload result is not yet available",
            ),
        }
    }
}
fn response(epoch: String, expected_generation: u64, outcome: Outcome) -> Response<Body> {
    match outcome {
        Outcome::Applied(generation) => json(
            StatusCode::OK,
            &value!({"epoch":epoch,"generation":generation}),
        ),
        Outcome::Report(mut report) => {
            report["epoch"] = value!(epoch);
            json(StatusCode::OK, &report)
        }
        Outcome::RestartRequired(fields) => json(
            StatusCode::UNPROCESSABLE_ENTITY,
            &value!({"status":"restart_required","applied":false,"epoch":epoch,"generation":expected_generation,"fields":fields}),
        ),
        Outcome::Rejected => error(StatusCode::UNPROCESSABLE_ENTITY, "config reload rejected"),
        Outcome::Stale => error(StatusCode::CONFLICT, "active config generation changed"),
    }
}
