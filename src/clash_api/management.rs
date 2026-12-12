use std::sync::Arc;
use std::time::Duration;

use hyper::{Method, Response, StatusCode};
use serde::Deserialize;
use serde_json::json as value;
use tokio::sync::{Semaphore, mpsc, oneshot};

use super::{ApiState, Body, error, json};
use crate::config::{BindLocation, ClashApiConfig};
use crate::inbound_access::InboundAccess;
use crate::process::reload_requests::{Outcome, Request as ReloadRequest};

pub(super) struct Management {
    pub access: Arc<InboundAccess>,
    pub reload: mpsc::Sender<ReloadRequest>,
    pub inbound_writes: Semaphore,
}

pub(super) enum Endpoint {
    InboundAccess,
    Runtime,
    Reload,
    EditConfig,
}

impl Endpoint {
    pub(super) fn inbound_write(&self, method: &Method, config: &ClashApiConfig) -> bool {
        matches!(self, Self::InboundAccess)
            && method == Method::POST
            && config.management_api
            && matches!(config.bind, BindLocation::Path(_))
    }

    pub(super) fn from_path(parts: &[String]) -> Option<Self> {
        match parts {
            [version, name] if version == "v1" => match name.as_str() {
                "inbound-access" => Some(Self::InboundAccess),
                "runtime" => Some(Self::Runtime),
                _ => None,
            },
            [version, name, action] if version == "v1" && name == "runtime" => {
                match action.as_str() {
                    "reload" => Some(Self::Reload),
                    "config" => Some(Self::EditConfig),
                    _ => None,
                }
            }
            _ => None,
        }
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

    async fn route(
        self,
        method: &Method,
        state: &ApiState,
        management: &Management,
        body: &[u8],
    ) -> Response<Body> {
        let (generation, ready) = state.runtime.readiness();
        match self {
            Self::Runtime if method == Method::GET => json(
                if ready {
                    StatusCode::OK
                } else {
                    StatusCode::SERVICE_UNAVAILABLE
                },
                &value!({"epoch":management.access.epoch(), "generation":generation, "ready":ready}),
            ),
            Self::Runtime => error(StatusCode::METHOD_NOT_ALLOWED, "use GET"),
            Self::Reload if method != Method::POST => {
                error(StatusCode::METHOD_NOT_ALLOWED, "use POST")
            }
            Self::EditConfig if method != Method::PATCH => {
                error(StatusCode::METHOD_NOT_ALLOWED, "use PATCH")
            }
            _ if !ready => error(StatusCode::SERVICE_UNAVAILABLE, "controller is not ready"),
            Self::InboundAccess => super::inbound_access::route(method, &management.access, body),
            Self::Reload => management.reload(body).await,
            Self::EditConfig => management.edit_config(body).await,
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
    epoch: String,
    generation: u64,
    changes: Vec<crate::config::runtime_edit::Edit>,
}

impl Management {
    async fn reload(&self, body: &[u8]) -> Response<Body> {
        let Ok(request) = serde_json::from_slice::<Reload>(body) else {
            return error(StatusCode::BAD_REQUEST, "invalid config reload request");
        };
        self.apply(request.epoch, request.generation, None).await
    }

    async fn edit_config(&self, body: &[u8]) -> Response<Body> {
        let Some(request) = crate::config::runtime_edit::decode_request::<EditConfig>(body) else {
            return error(StatusCode::BAD_REQUEST, "invalid config edit request");
        };
        self.apply(request.epoch, request.generation, Some(request.changes))
            .await
    }

    async fn apply(
        &self,
        epoch: String,
        expected_generation: u64,
        edits: Option<Vec<crate::config::runtime_edit::Edit>>,
    ) -> Response<Body> {
        if self.access.epoch() != epoch {
            return error(StatusCode::CONFLICT, "runtime epoch changed");
        }
        let (reply, result) = oneshot::channel();
        if self
            .reload
            .try_send(ReloadRequest {
                expected_generation,
                edits,
                reply,
            })
            .is_err()
        {
            return error(
                StatusCode::SERVICE_UNAVAILABLE,
                "config reload queue is unavailable",
            );
        }
        match tokio::time::timeout(Duration::from_secs(30), result).await {
            Ok(Ok(Outcome::Applied(generation))) => json(
                StatusCode::OK,
                &value!({"epoch":epoch,"generation":generation}),
            ),
            Ok(Ok(Outcome::Rejected)) => {
                error(StatusCode::UNPROCESSABLE_ENTITY, "config reload rejected")
            }
            Ok(Ok(Outcome::Stale)) => {
                error(StatusCode::CONFLICT, "active config generation changed")
            }
            Ok(Err(_)) => error(StatusCode::SERVICE_UNAVAILABLE, "config reload interrupted"),
            Err(_) => error(
                StatusCode::GATEWAY_TIMEOUT,
                "config reload result is not yet available",
            ),
        }
    }
}
