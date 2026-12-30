//! Local management adapter. Never serialize WireguardPeer directly: it can
//! contain a PSK. Keep both rejected bodies and provider errors out of logs.
use hyper::{Method, Response, StatusCode};
use serde::Deserialize;
use serde_json::json as value;
use std::sync::Arc;

use super::{Body, error, json};
use crate::{
    config::wireguard::WireguardKey,
    control::runtime::ControlRuntime,
    wireguard::live::{Directory, Error, Server, Snapshot, Upsert},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mutation {
    epoch: String,
    generation: u64,
    server_id: String,
    revision: u64,
    #[serde(default)]
    upsert: Vec<Upsert>,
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
        Error::Capacity => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "WireGuard traffic capacity exhausted",
        ),
        Error::Offline => error(
            StatusCode::SERVICE_UNAVAILABLE,
            "WireGuard server unavailable",
        ),
    }
}

fn snapshot(
    traffic: &str,
    id: &str,
    epoch: &str,
    generation: u64,
    state: &Snapshot,
) -> Response<Body> {
    let peers = peer_list(state);
    json(
        StatusCode::OK,
        &value!({ "server_id":id, "traffic":traffic, "epoch":epoch, "generation":generation, "revision":state.revision, "peers":peers }),
    )
}

fn peer_list(state: &Snapshot) -> Vec<serde_json::Value> {
    state
        .peers()
        .map(|(peer, identity)| {
            value!({
                "public_key": peer.public_key,
                "subject_id": identity.subject_id,
                "device_id": identity.device_id,
                "peer_id": identity.peer_id,
                "allowed_ips": peer.allowed_ips,
                "has_pre_shared_key": peer.pre_shared_key.is_some(),
                "persistent_keepalive": peer.persistent_keepalive,
                "endpoint": peer.endpoint,
            })
        })
        .collect()
}

pub(super) fn raw_available(runtime: &ControlRuntime) -> bool {
    runtime
        .with_ready_generation(None, |active| {
            active
                .wireguard_servers
                .values()
                .any(|server| server.traffic == "raw_ip" && server.snapshot().is_ok())
        })
        .unwrap_or(false)
}

pub(super) fn available(runtime: &ControlRuntime) -> bool {
    runtime
        .with_ready_generation(None, |active| !active.wireguard_servers.is_empty())
        .unwrap_or(false)
}

pub(super) async fn route(
    method: &Method,
    id: Option<&str>,
    runtime: &Arc<ControlRuntime>,
    epoch: &str,
    body: &[u8],
) -> Response<Body> {
    let Some(id) = id else {
        return directory(runtime, method, epoch);
    };
    let Ok((generation, server)) = runtime.with_ready_generation(None, |active| {
        (active.id, active.wireguard_servers.get(id).cloned())
    }) else {
        return failure(Error::Offline);
    };
    let Some(server) = server else {
        return error(StatusCode::NOT_FOUND, "WireGuard server not found");
    };
    let version = ServerVersion {
        id,
        epoch,
        generation,
    };
    version.route(method, &server, runtime, body).await
}

fn directory(runtime: &ControlRuntime, method: &Method, epoch: &str) -> Response<Body> {
    runtime
        .with_ready_generation(None, |active| {
            list_servers(method, epoch, active.id, &active.wireguard_servers)
        })
        .unwrap_or_else(|_| failure(Error::Offline))
}

fn list_servers(
    method: &Method,
    epoch: &str,
    generation: u64,
    servers: &Directory,
) -> Response<Body> {
    if *method != Method::GET {
        return error(StatusCode::METHOD_NOT_ALLOWED, "use GET");
    }
    let servers: Vec<_> = servers
        .iter()
        .map(|(id, server)| {
            value!({
                "server_id": id, "tag":server.tag, "traffic":server.traffic, "protocol":server.protocol,
                "revision":server.snapshot().ok().map(|state| state.revision)
            })
        })
        .collect();
    json(
        StatusCode::OK,
        &value!({"epoch":epoch,"generation":generation,"servers":servers}),
    )
}

struct ServerVersion<'a> {
    id: &'a str,
    epoch: &'a str,
    generation: u64,
}

impl ServerVersion<'_> {
    async fn route(
        &self,
        method: &Method,
        server: &Arc<Server>,
        runtime: &Arc<ControlRuntime>,
        body: &[u8],
    ) -> Response<Body> {
        let result = match *method {
            Method::GET => runtime
                .with_ready_generation(Some(self.generation), |_| server.snapshot())
                .unwrap_or(Err(Error::Offline)),
            Method::POST => self
                .apply(server, runtime, body)
                .await
                .inspect(|state| self.log_revision(state.revision))
                .inspect_err(|_| log::warn!("peers.rejected generation={}", self.generation)),
            _ => return error(StatusCode::METHOD_NOT_ALLOWED, "use GET or POST"),
        };
        match result {
            Ok(state) => snapshot(server.traffic, self.id, self.epoch, self.generation, &state),
            Err(reason) => failure(reason),
        }
    }

    fn log_revision(&self, revision: u64) {
        log::info!(
            "peers.applied generation={} revision={revision}",
            self.generation
        );
    }

    async fn apply(
        &self,
        server: &Arc<Server>,
        runtime: &Arc<ControlRuntime>,
        body: &[u8],
    ) -> Result<Arc<Snapshot>, Error> {
        let input: Mutation = serde_json::from_slice(body).map_err(|_| Error::Invalid)?;
        if input.epoch != self.epoch
            || input.generation != self.generation
            || input.server_id != self.id
        {
            return Err(Error::Stale);
        }
        let valid = generation_check(runtime, self.generation);
        server
            .clone()
            .apply(input.revision, input.upsert, input.revoke, valid)
            .await
    }
}

fn generation_check(
    runtime: &Arc<ControlRuntime>,
    generation: u64,
) -> Box<dyn FnOnce() -> bool + Send> {
    let runtime = Arc::downgrade(runtime);
    Box::new(move || {
        runtime.upgrade().is_some_and(|runtime| {
            runtime
                .with_ready_generation(Some(generation), |_| ())
                .is_ok()
        })
    })
}
