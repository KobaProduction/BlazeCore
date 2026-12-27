//! Local management adapter. Never serialize WireguardPeer directly: it can
//! contain a PSK. Keep both rejected bodies and provider errors out of logs.
use hyper::{Method, Response, StatusCode};
use serde::Deserialize;
use serde_json::json as value;
use std::sync::Arc;

use super::{Body, error, json};
use crate::{
    config::wireguard::{WireguardKey, WireguardPeer},
    control::runtime::ControlRuntime,
    wireguard::live::{Error, Snapshot},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mutation {
    epoch: String,
    generation: u64,
    server_id: String,
    revision: u64,
    #[serde(default)]
    upsert: Vec<WireguardPeer>,
    #[serde(default)]
    revoke: Vec<WireguardKey>,
}

fn failure(reason: Error) -> Response<Body> {
    match reason {
        Error::Stale => error(StatusCode::CONFLICT, "stale WireGuard server version"),
        Error::Conflict => error(
            StatusCode::CONFLICT,
            "conflicting allowed IPs or unknown peer",
        ),
        Error::Invalid => error(StatusCode::BAD_REQUEST, "invalid WireGuard peer change"),
        Error::Offline => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "WireGuard server unavailable",
        ),
    }
}

fn snapshot(id: &str, epoch: &str, generation: u64, state: &Snapshot) -> Response<Body> {
    let peers: Vec<_> = state
        .peers()
        .map(|peer| {
            value!({
                "public_key": peer.public_key,
                "allowed_ips": peer.allowed_ips,
                "has_pre_shared_key": peer.pre_shared_key.is_some(),
                "persistent_keepalive": peer.persistent_keepalive,
                "endpoint": peer.endpoint,
            })
        })
        .collect();
    json(
        StatusCode::OK,
        &value!({
            "server_id":id, "epoch":epoch, "generation":generation,
            "revision":state.revision, "peers":peers
        }),
    )
}

pub(super) async fn route(
    method: &Method,
    id: Option<&str>,
    runtime: &Arc<ControlRuntime>,
    epoch: &str,
    body: &[u8],
) -> Response<Body> {
    let Ok((generation, servers)) =
        runtime.with_ready_generation(None, |active| (active.id, active.wireguard_servers.clone()))
    else {
        return failure(Error::Offline);
    };
    let Some(id) = id else {
        if *method != Method::GET {
            return error(StatusCode::METHOD_NOT_ALLOWED, "use GET");
        }
        let servers: Vec<_> = servers
            .iter()
            .map(|(id, server)| {
                value!({
                    "server_id": id, "tag":server.tag, "protocol":server.protocol,
                    "revision":server.snapshot().ok().map(|state| state.revision)
                })
            })
            .collect();
        return json(
            StatusCode::OK,
            &value!({"epoch":epoch,"generation":generation,"servers":servers}),
        );
    };
    let Some(server) = servers.get(id) else {
        return error(StatusCode::NOT_FOUND, "WireGuard server not found");
    };
    let result = match *method {
        Method::GET => server.snapshot(),
        Method::POST => {
            let Ok(input) = serde_json::from_slice::<Mutation>(body) else {
                return failure(Error::Invalid);
            };
            if input.epoch != epoch || input.generation != generation || input.server_id != id {
                return failure(Error::Stale);
            }
            let runtime = Arc::downgrade(runtime);
            let valid = Box::new(move || {
                runtime.upgrade().is_some_and(|runtime| {
                    runtime
                        .with_ready_generation(Some(generation), |_| ())
                        .is_ok()
                })
            });
            server
                .clone()
                .apply(input.revision, input.upsert, input.revoke, valid)
                .await
        }
        _ => return error(StatusCode::METHOD_NOT_ALLOWED, "use GET or POST"),
    };
    match result {
        Ok(state) => snapshot(id, epoch, generation, &state),
        Err(reason) => failure(reason),
    }
}
