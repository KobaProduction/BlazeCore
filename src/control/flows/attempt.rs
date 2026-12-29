//! One diagnostic lifetime, from ingress preparation through the final reply.
//! Deadline owners keep a handle while dropping an in-flight setup future.
use super::{FlowContext, registration};
use crate::address::{NetLocation, ResolvedLocation};
use crate::traffic::diagnostics::{Context, Data, Destination, Hub, label};
use log::Level;
use parking_lot::Mutex;
use std::{io::ErrorKind, sync::Arc};

#[derive(Debug, Clone, Default)]
pub(crate) struct Attempt(Option<Arc<Pending>>);

#[derive(Debug)]
struct Pending {
    id: String,
    hub: Arc<Hub>,
    context: Arc<Context>,
    network: &'static str,
    state: Mutex<Option<State>>,
}

#[derive(Debug)]
struct State {
    registered: bool,
    detected_protocol: Option<&'static str>,
    phase: &'static str,
    chain: Vec<String>,
    destination: Option<Box<Destination>>,
}

impl Attempt {
    pub(crate) fn start(flow: &FlowContext, network: &'static str, target: &NetLocation) -> Self {
        let Some(registry) = flow.registry.traffic.get() else {
            return Self::default();
        };
        let hub = &registry.diagnostics;
        if !hub.enabled(Level::Warn) {
            return Self::default();
        }
        Self::begin(flow, network, target, registry)
    }

    fn begin(
        flow: &FlowContext,
        network: &'static str,
        target: &NetLocation,
        registry: &crate::traffic::Registry,
    ) -> Self {
        let hub = &registry.diagnostics;
        let access = crate::inbound_access::accounting();
        let key = registration::dimensions(flow, access.as_deref(), registry);
        if !hub.starts_trace(Level::Warn, &key) {
            return Self::default();
        }
        let id = crate::uuid_util::generate_uuid();
        let context = Context::new(&id, key, Some(flow.generation));
        let state = State::new(hub, &context, target);
        Self(Some(Arc::new(Pending {
            id,
            hub: hub.clone(),
            context,
            network,
            state: Mutex::new(Some(state)),
        })))
    }

    pub(crate) fn active(&self) -> bool {
        self.0.is_some()
    }

    pub(crate) fn phase(&self, phase: &'static str) {
        self.update(|state| state.phase = phase);
    }

    pub(crate) fn detected(&self, protocol: Option<crate::rules::Protocol>) {
        self.update(|state| state.detected_protocol = protocol.map(|p| p.as_str()));
    }

    pub(crate) fn routing(&self, protocol: Option<crate::rules::Protocol>) {
        self.update(|state| {
            state.phase = "routing";
            state.detected_protocol = protocol.map(|p| p.as_str());
        });
    }

    fn update(&self, f: impl FnOnce(&mut State)) {
        if let Some(pending) = &self.0
            && let Some(state) = pending.state.lock().as_mut()
        {
            f(state);
        }
    }

    pub(crate) fn path(&self, names: impl FnOnce() -> Vec<String>) {
        self.update(|state| {
            let names = names();
            state.chain = if names.is_empty() {
                vec!["DIRECT".into()]
            } else {
                names.iter().take(8).map(|name| label(name)).collect()
            };
        });
    }

    pub(crate) fn routed(&self, target: &ResolvedLocation, sniff: Option<&str>) {
        self.update(|state| {
            if let Some(detail) = &mut state.destination {
                detail.ip = target
                    .resolved_addr()
                    .map(|addr| addr.ip().to_string())
                    .unwrap_or_else(|| ip(target.location()));
                detail.port = target.location().port().to_string();
                if let Some(host) = target.location().address().hostname() {
                    detail.host = label(host);
                }
                detail.sniff_host = label(sniff.unwrap_or_default());
            }
        });
    }

    pub(crate) fn fail(&self, kind: ErrorKind) {
        if let Some(pending) = &self.0 {
            pending.fail(kind);
        }
    }

    pub(crate) fn finish(&self) -> Option<(String, Arc<Context>)> {
        let pending = self.0.as_ref()?;
        // Registration disarms cancellation on drop, but an explicit prelude
        // error still belongs to this attempt until the ingress owner returns.
        pending.state.lock().as_mut()?.registered = true;
        Some((pending.id.clone(), pending.context.clone()))
    }
}

impl State {
    fn new(hub: &Hub, context: &Context, target: &NetLocation) -> Self {
        let destination = hub.detailed(Level::Warn, context).then(|| {
            Box::new(Destination {
                ip: ip(target),
                port: target.port().to_string(),
                host: label(target.address().hostname().unwrap_or_default()),
                sniff_host: String::new(),
                process: None,
            })
        });
        Self {
            registered: false,
            detected_protocol: None,
            phase: "prepare",
            chain: Vec::new(),
            destination,
        }
    }
}

fn ip(target: &NetLocation) -> String {
    if target.address().hostname().is_none() {
        target.address().to_string()
    } else {
        String::new()
    }
}

impl Pending {
    fn fail(&self, kind: ErrorKind) {
        let Some(state) = self.state.lock().take() else {
            return;
        };
        self.hub.emit(
            self.context.clone(),
            Level::Warn,
            Data::DialFailed {
                network: self.network,
                phase: state.phase,
                detected_protocol: state.detected_protocol,
                error_kind: format!("{kind:?}"),
                chain: state.chain,
                destination: state.destination,
            },
        );
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        // A caller can cancel setup without polling it to a Result.
        if self
            .state
            .get_mut()
            .as_ref()
            .is_some_and(|state| !state.registered)
        {
            self.fail(ErrorKind::Interrupted);
        }
    }
}
