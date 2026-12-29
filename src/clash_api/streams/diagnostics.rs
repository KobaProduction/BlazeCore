use super::{ApiState, Bytes, HashMap, Kind, Subscription, io, json, json_bytes};
use crate::control::logs::Records;
use crate::control::logs::{LogEvent, level_name};
use crate::traffic::{
    diagnostics::{Data, Event, Feed, Hub},
    query::Dimensions,
};
use log::{Level, LevelFilter};
use std::sync::Arc;
use tokio::sync::broadcast::error::RecvError;

type Query = HashMap<String, String>;

pub(super) enum Channel {
    Core(Core),
    Traffic(Traffic),
}

pub(super) struct Core {
    records: Records,
    failures: Option<Feed>,
    initial: Option<Bytes>,
}

pub(super) struct Traffic {
    feed: Feed,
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
        let critical = query.get("level").is_some_and(|s| s == "critical");
        let records =
            state
                .runtime
                .logs
                .subscribe(level, critical, query.get("component").cloned());
        let management = state.management.as_ref().ok_or_else(invalid)?;
        let hub = &management.access.traffic.diagnostics;
        let failures = records
            .filter
            .accepts(Level::Warn, FAILURE_COMPONENT, false)
            .then(|| hub.subscribe(LevelFilter::Warn, Dimensions::default(), None, false));
        Ok(Self {
            records,
            failures,
            initial: Some(readiness(state)?),
        })
    }

    async fn next(&mut self) -> io::Result<Bytes> {
        if let Some(frame) = self.initial.take() {
            return Ok(frame);
        }
        tokio::select! {
            result = self.records.rx.recv() => match result {
                Ok(event) => core_frame(&event),
                Err(error) => gap("core", error),
            },
            result = failure_frame(&mut self.failures) => result,
        }
    }
}

const FAILURE_COMPONENT: &str = "blazecore::routing";

async fn failure_frame(failures: &mut Option<Feed>) -> io::Result<Bytes> {
    let Some(feed) = failures else {
        return std::future::pending().await;
    };
    match feed.rx.recv().await {
        Ok(event) => core_frame(&failure_record(&event)),
        Err(error) => gap("core", error),
    }
}

fn failure_message(event: &Event) -> String {
    match &event.data {
        Data::DialFailed {
            network,
            phase,
            error_kind,
            detected_protocol,
            ..
        } => {
            let mut message = format!(
                "routing.failed network={network} phase={phase} error_kind={error_kind} elapsed_ms={}",
                event.elapsed_ms
            );
            if let Some(protocol) = detected_protocol {
                message.push_str(" detected_protocol=");
                message.push_str(protocol);
            }
            message
        }
        _ => "routing.failed".to_owned(),
    }
}

fn failure_record(event: &Event) -> LogEvent {
    let message = failure_message(event);
    LogEvent {
        time: event.time.to_rfc3339(),
        trace_id: Some(event.context.trace_id.clone()),
        span_id: Some(event.span().0),
        level: Level::Warn,
        critical: false,
        component: FAILURE_COMPONENT,
        line: None,
        message,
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
        "line":event.line, "message":event.message, "trace_id":event.trace_id, "span_id":event.span_id,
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
            Some("destination") => true,
            _ => return Err(invalid()),
        };
        Ok(Self {
            feed: hub.subscribe(level, filter, query.get("trace_id").cloned(), detailed),
            detailed,
        })
    }

    async fn next(&mut self) -> io::Result<Bytes> {
        match self.feed.rx.recv().await {
            Ok(event) => traffic_frame(&event, self.detailed),
            Err(error) => gap("traffic", error),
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
    let (span_id, parent_span_id) = event.span();
    if detailed
        && let Data::RouteSelected { destination, .. } | Data::DialFailed { destination, .. } =
            &event.data
    {
        data["destination"] = json!(destination);
    }
    json_bytes(&json!({
        "channel":"traffic", "time":event.time.to_rfc3339(), "elapsed_ms":event.elapsed_ms,
        "level":level, "severity_number":number, "generation":context.generation,
        "identity":context.identity, "trace_id":context.trace_id,
        "span_id":span_id, "parent_span_id":parent_span_id, "data":data,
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
        "time":chrono::Utc::now().to_rfc3339(), "skipped":count, "skipped_before_filter":count,
    }))
}

#[cfg(test)]
mod tests;
