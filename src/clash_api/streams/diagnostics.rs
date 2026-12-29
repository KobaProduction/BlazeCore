use super::{ApiState, Bytes, HashMap, Kind, Subscription, io, json, json_bytes};
use crate::control::logs::{LogEvent, level_name};
use crate::traffic::{
    diagnostics::{Data, Event, Feed, Hub},
    query::Dimensions,
};
use log::{Level, LevelFilter};
use std::sync::Arc;
use tokio::sync::broadcast::{Receiver, error::RecvError};

type Query = HashMap<String, String>;

pub(super) enum Channel {
    Core(Core),
    Traffic(Traffic),
}

pub(super) struct Core {
    rx: Receiver<LogEvent>,
    initial: Option<Bytes>,
    level: LevelFilter,
    critical: bool,
    component: Option<String>,
}

pub(super) struct Traffic {
    feed: Feed,
    level: LevelFilter,
    filter: Dimensions,
    trace_id: Option<String>,
    detailed: bool,
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "invalid diagnostic channel or filter",
    )
}

impl Subscription {
    pub(in crate::clash_api) fn attach(
        mut self,
        state: &ApiState,
        query: &Query,
    ) -> io::Result<Self> {
        let Some(channel) = query.get("channel") else {
            return Ok(self);
        };
        let management = state.management.as_ref().ok_or_else(invalid)?;
        if !matches!(self.kind, Kind::Logs) || self.level == LevelFilter::Off {
            return Err(invalid());
        }
        let source = match channel.as_str() {
            "core" => Channel::Core(Core::new(state, query, self.level)?),
            "traffic" => Channel::Traffic(Traffic::new(
                &management.access.traffic.diagnostics,
                query,
                self.level,
            )?),
            _ => return Err(invalid()),
        };
        self.channel = Some(Box::new(source));
        Ok(self)
    }
}

impl Channel {
    pub(super) async fn next(&mut self) -> io::Result<Bytes> {
        match self {
            Self::Core(core) => core.next().await,
            Self::Traffic(traffic) => traffic.next().await,
        }
    }
}

fn validate(query: &Query, extra: &[&str]) -> io::Result<()> {
    for (key, value) in query {
        if !matches!(key.as_str(), "channel" | "level" | "format") && !extra.contains(&key.as_str())
        {
            return Err(invalid());
        }
        if value.is_empty() || value.len() > 255 {
            return Err(invalid());
        }
    }
    Ok(())
}

impl Core {
    fn new(state: &ApiState, query: &Query, level: LevelFilter) -> io::Result<Self> {
        validate(query, &["component"])?;
        Ok(Self {
            rx: state.runtime.logs.sender.subscribe(),
            initial: Some(readiness(state)?),
            level,
            critical: query.get("level").is_some_and(|s| s == "critical"),
            component: query.get("component").cloned(),
        })
    }

    fn accepts(&self, event: &LogEvent) -> bool {
        event.level.to_level_filter() <= self.level
            && (!self.critical || event.critical)
            && self
                .component
                .as_ref()
                .is_none_or(|name| event.component.starts_with(name))
    }

    async fn next(&mut self) -> io::Result<Bytes> {
        if let Some(frame) = self.initial.take() {
            return Ok(frame);
        }
        loop {
            match self.rx.recv().await {
                Ok(event) if self.accepts(&event) => return core_frame(&event),
                Ok(_) => (),
                Err(error) => return gap("core", error),
            }
        }
    }
}

fn readiness(state: &ApiState) -> io::Result<Bytes> {
    let (generation, ready) = state.runtime.readiness();
    json_bytes(&json!({
        "channel":"core", "event":"runtime_state", "time":chrono::Utc::now().to_rfc3339(),
        "generation":generation, "ready":ready,
    }))
}

fn core_frame(event: &LogEvent) -> io::Result<Bytes> {
    let (level, number) = if event.critical {
        ("critical", 21)
    } else {
        severity(event.level)
    };
    json_bytes(&json!({
        "channel":"core", "time":event.time, "event":"log",
        "level":level, "severity_number":number, "component":event.component,
        "line":event.line, "message":event.message,
    }))
}

impl Traffic {
    fn new(hub: &Arc<Hub>, query: &Query, level: LevelFilter) -> io::Result<Self> {
        if level < LevelFilter::Warn {
            return Err(invalid());
        }
        let filter = dimensions(query)?;
        let detailed = match query.get("details").map(String::as_str) {
            None => false,
            Some("destination") if level >= LevelFilter::Info => true,
            _ => return Err(invalid()),
        };
        Ok(Self {
            feed: hub.subscribe(level, detailed),
            level,
            filter,
            detailed,
            trace_id: query.get("trace_id").cloned(),
        })
    }

    fn accepts(&self, event: &Event) -> bool {
        event.level.to_level_filter() <= self.level
            && event.context.identity.matches(&self.filter)
            && self
                .trace_id
                .as_ref()
                .is_none_or(|id| id == &event.context.trace_id)
    }

    async fn next(&mut self) -> io::Result<Bytes> {
        loop {
            match self.feed.rx.recv().await {
                Ok(event) if self.accepts(&event) => return traffic_frame(&event, self.detailed),
                Ok(_) => (),
                Err(error) => return gap("traffic", error),
            }
        }
    }
}

const TRAFFIC_KEYS: &[&str] = &[
    "subject_id",
    "device_id",
    "peer_id",
    "server_id",
    "inbound_tag",
    "protocol",
    "trace_id",
    "details",
];

fn dimensions(query: &Query) -> io::Result<Dimensions> {
    validate(query, TRAFFIC_KEYS)?;
    Ok(Dimensions {
        subject_id: query.get("subject_id").cloned(),
        device_id: query.get("device_id").cloned(),
        peer_id: query.get("peer_id").cloned(),
        server_id: query.get("server_id").cloned(),
        inbound_tag: query.get("inbound_tag").cloned(),
        protocol: query.get("protocol").cloned(),
    })
}

fn traffic_frame(event: &Event, detailed: bool) -> io::Result<Bytes> {
    let context = &event.context;
    let (level, number) = severity(event.level);
    let mut data = serde_json::to_value(&event.data).map_err(io::Error::other)?;
    if detailed && let Data::RouteSelected { destination, .. } = &event.data {
        data["destination"] = json!(destination);
    }
    json_bytes(&json!({
        "channel":"traffic", "time":event.time.to_rfc3339(), "elapsed_ms":event.elapsed_ms,
        "level":level, "severity_number":number, "generation":context.generation,
        "identity":context.identity, "trace_id":context.trace_id,
        "span_id":context.trace_id.get(16..), "data":data,
    }))
}

fn severity(level: Level) -> (&'static str, u8) {
    let number = match level {
        Level::Trace => 1,
        Level::Debug => 5,
        Level::Info => 9,
        Level::Warn => 13,
        Level::Error => 17,
    };
    (level_name(level.to_level_filter()), number)
}

fn gap(channel: &str, error: RecvError) -> io::Result<Bytes> {
    let RecvError::Lagged(count) = error else {
        return Err(io::ErrorKind::BrokenPipe.into());
    };
    json_bytes(&json!({
        "channel":channel, "event":"lagged", "level":"warning", "severity_number":13,
        "time":chrono::Utc::now().to_rfc3339(), "skipped_before_filter":count,
    }))
}

#[cfg(test)]
mod tests;
