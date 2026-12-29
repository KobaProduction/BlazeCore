use std::collections::HashMap;
use std::io;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use hyper_tungstenite::tungstenite::{
    Message,
    protocol::{CloseFrame, frame::coding::CloseCode},
};
use serde_json::json;
use tokio::sync::{OwnedSemaphorePermit, mpsc, watch};
use tokio_util::sync::CancellationToken;

use blazecore_application::connection_observations::{RssSampler, TrafficSampler};

use super::{ApiState, json_bytes};

pub struct Sample {
    sequence: u64,
    pub connections: Result<Bytes, Arc<io::Error>>,
    pub traffic: Bytes,
    pub memory: Bytes,
    pub rss: u64,
}

impl Sample {
    pub fn initial() -> Self {
        Self {
            sequence: 0,
            connections: Ok(Bytes::from_static(
                b"{\"uploadTotal\":0,\"downloadTotal\":0,\"memory\":0,\"connections\":[]}",
            )),
            traffic: Bytes::from_static(b"{\"up\":0,\"down\":0,\"upTotal\":0,\"downTotal\":0}"),
            memory: Bytes::from_static(b"{\"inuse\":0,\"oslimit\":0}"),
            rss: 0,
        }
    }
}

struct SerializedConnections {
    sequence: u64,
    bytes: Result<Bytes, Arc<io::Error>>,
    upload_total: u64,
    download_total: u64,
}

impl SerializedConnections {
    fn new(snapshot: crate::control::flows::ConnectionsSnapshot) -> Self {
        Self {
            sequence: snapshot.sequence,
            bytes: json_bytes(&snapshot).map_err(Arc::new),
            upload_total: snapshot.upload_total,
            download_total: snapshot.download_total,
        }
    }
}

async fn snapshot(
    flows: Arc<crate::control::flows::FlowRegistry>,
    gate: Arc<tokio::sync::Semaphore>,
    rss: u64,
) -> io::Result<SerializedConnections> {
    let permit = gate.acquire_owned().await.map_err(io::Error::other)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        SerializedConnections::new(flows.snapshot(rss))
    })
    .await
    .map_err(io::Error::other)
}

pub(super) async fn connections(state: &ApiState) -> io::Result<Bytes> {
    let rss = state.samples.borrow().rss;
    snapshot(state.runtime.flows.clone(), state.snapshots.clone(), rss)
        .await?
        .bytes
        .map_err(|error| io::Error::new(error.kind(), error))
}

pub async fn sample(state: Arc<ApiState>, sender: watch::Sender<Sample>) {
    let mut interval = sample_interval();
    let mut traffic_sampler = TrafficSampler::default();
    let mut rss_sampler = RssSampler::default();
    let mut previous = Instant::now();
    let mut oversized = false;
    loop {
        tokio::select! { _ = state.cancel.cancelled() => return, _ = interval.tick() => {} }
        let rss = sample_memory(&mut rss_sampler);
        let Ok(snapshot) =
            snapshot(state.runtime.flows.clone(), state.snapshots.clone(), rss).await
        else {
            return;
        };
        let traffic = snapshot.sample(&mut traffic_sampler, &mut previous);
        snapshot.update_size(&mut oversized);
        sender.send_replace(snapshot.frame(rss, traffic));
    }
}

fn sample_interval() -> tokio::time::Interval {
    let mut interval = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(1),
        Duration::from_secs(1),
    );
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    interval
}
fn sample_memory(rss_sampler: &mut RssSampler) -> u64 {
    let memory =
        rss_sampler.sample(memory_stats::memory_stats().map(|memory| memory.physical_mem as u64));
    if memory.entered_failure {
        log::warn!("Clash API could not sample process RSS; keeping last sample");
    }
    memory.bytes
}
impl SerializedConnections {
    fn update_size(&self, oversized: &mut bool) {
        if self.bytes.is_err() && !*oversized {
            log::warn!(
                "Clash API connection snapshot exceeds response limit; retaining complete tracking"
            );
        }
        *oversized = self.bytes.is_err();
    }
    fn sample(&self, traffic_sampler: &mut TrafficSampler, previous: &mut Instant) -> Bytes {
        let elapsed = previous.elapsed();
        *previous = Instant::now();
        let counters = traffic_sampler.sample(self.upload_total, self.download_total, elapsed);
        json_bytes(&json!({
            "up": counters.upload_rate,
            "down": counters.download_rate,
            "upTotal": counters.upload_total,
            "downTotal": counters.download_total,
        }))
        .expect("bounded traffic DTO")
    }
    fn frame(self, rss: u64, traffic: Bytes) -> Sample {
        Sample {
            sequence: self.sequence,
            connections: self.bytes,
            traffic,
            memory: json_bytes(&json!({"inuse":rss,"oslimit":0})).unwrap(),
            rss,
        }
    }
}
#[derive(Clone, Copy)]
pub enum Kind {
    Connections,
    Traffic,
    Memory,
    Logs,
}

mod diagnostics;

pub struct Subscription {
    channel: Option<Box<diagnostics::Channel>>,
    pub kind: Kind,
    interval: Duration,
    level: log::LevelFilter,
    structured: bool,
}

impl Subscription {
    pub fn parse(path: &str, query: &HashMap<String, String>) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid stream parameters");
        let kind = match path {
            "connections" => Kind::Connections,
            "traffic" => Kind::Traffic,
            "memory" => Kind::Memory,
            "logs" => Kind::Logs,
            _ => return Err(invalid()),
        };
        let interval = Self::interval(query)?;
        let level = Self::level(query)?;
        let structured = Self::structured(query)?;
        Ok(Self {
            kind,
            channel: None,
            interval: Duration::from_millis(interval),
            level,
            structured,
        })
    }

    fn structured(query: &HashMap<String, String>) -> io::Result<bool> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid stream parameters");
        let structured = match query.get("format").map(String::as_str) {
            None | Some("") => false,
            Some("structured") => true,
            _ => return Err(invalid()),
        };
        Ok(structured)
    }
    fn interval(query: &HashMap<String, String>) -> io::Result<u64> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid stream parameters");
        let interval: u64 = query
            .get("interval")
            .map(|value| value.parse())
            .transpose()
            .map_err(|_| invalid())?
            .unwrap_or(1000);
        if !(250..=60000).contains(&interval) {
            return Err(invalid());
        }
        Ok(interval)
    }
    fn level(query: &HashMap<String, String>) -> io::Result<log::LevelFilter> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid stream parameters");
        let level = query.get("level").map(String::as_str).unwrap_or("info");
        crate::logging::parse_log_level(match level {
            "critical" if query.get("channel").is_some_and(|c| c == "core") => "error",
            "warning" => "warn",
            "silent" => "off",
            level => level,
        })
        .ok_or_else(invalid)
    }
}

struct Source {
    runtime: Arc<crate::control::runtime::ControlRuntime>,
    first: bool,
    last_sequence: u64,
    subscription: Subscription,
    samples: watch::Receiver<Sample>,
    logs: Option<tokio::sync::broadcast::Receiver<crate::control::logs::LogEvent>>,
    interval: tokio::time::Interval,
    snapshots: Arc<tokio::sync::Semaphore>,
}

impl Source {
    fn new(state: &ApiState, subscription: Subscription) -> Self {
        let mut interval = tokio::time::interval_at(
            tokio::time::Instant::now() + subscription.interval,
            subscription.interval,
        );
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let logs = (matches!(subscription.kind, Kind::Logs) && subscription.channel.is_none())
            .then(|| state.runtime.logs.sender.subscribe());
        let mut samples = state.samples.clone();
        samples.borrow_and_update();
        Self {
            runtime: state.runtime.clone(),
            first: true,
            last_sequence: 0,
            subscription,
            samples,
            logs,
            interval,
            snapshots: state.snapshots.clone(),
        }
    }

    async fn next(&mut self) -> io::Result<Bytes> {
        match self.subscription.kind {
            Kind::Logs => match self.subscription.channel.as_mut() {
                Some(channel) => channel.next().await,
                None => self.log().await,
            },
            Kind::Connections => self.connections().await,
            Kind::Traffic | Kind::Memory => self.metric().await,
        }
    }
    async fn log(&mut self) -> io::Result<Bytes> {
        loop {
            match self.logs.as_mut().expect("log subscription").recv().await {
                Ok(event) if event.level.to_level_filter() <= self.subscription.level => {
                    let level = crate::control::logs::level_name(event.level.to_level_filter());
                    return json_bytes(&if self.subscription.structured {
                        json!({"time":event.time,"level":level,"message":event.message,"fields":[]})
                    } else {
                        json!({"type":level,"payload":event.message})
                    });
                }
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(_) => return Err(io::ErrorKind::BrokenPipe.into()),
            }
        }
    }
    async fn connections(&mut self) -> io::Result<Bytes> {
        if self.first || self.subscription.interval != Duration::from_secs(1) {
            if !self.first {
                self.interval.tick().await;
            }
            let rss = self.samples.borrow().rss;
            let snapshot =
                snapshot(self.runtime.flows.clone(), self.snapshots.clone(), rss).await?;
            self.first = false;
            self.last_sequence = snapshot.sequence;
            return snapshot
                .bytes
                .map_err(|error| io::Error::new(error.kind(), error));
        }
        self.shared().await
    }
    async fn shared(&mut self) -> io::Result<Bytes> {
        loop {
            self.samples.changed().await.map_err(io::Error::other)?;
            let sample = self.samples.borrow_and_update();
            // A shared snapshot may finish serializing after a newer first frame.
            if sample.sequence > self.last_sequence {
                self.last_sequence = sample.sequence;
                return sample
                    .connections
                    .clone()
                    .map_err(|error| io::Error::new(error.kind(), error));
            }
        }
    }
    async fn metric(&mut self) -> io::Result<Bytes> {
        if std::mem::take(&mut self.first) && matches!(self.subscription.kind, Kind::Memory) {
            return Ok(Sample::initial().memory);
        }
        self.samples.changed().await.map_err(io::Error::other)?;
        let sample = self.samples.borrow_and_update();
        Ok(match self.subscription.kind {
            Kind::Traffic => sample.traffic.clone(),
            _ => sample.memory.clone(),
        })
    }
}

pub async fn websocket(
    state: Arc<ApiState>,
    websocket: hyper_tungstenite::HyperWebsocket,
    subscription: Subscription,
    permit: OwnedSemaphorePermit,
    connection_permit: Arc<OwnedSemaphorePermit>,
) {
    let Ok(websocket) = websocket.await else {
        return;
    };
    serve_websocket(state, websocket, subscription, permit, connection_permit).await;
}

async fn serve_websocket<S>(
    state: Arc<ApiState>,
    websocket: hyper_tungstenite::WebSocketStream<S>,
    subscription: Subscription,
    _permit: OwnedSemaphorePermit,
    _connection_permit: Arc<OwnedSemaphorePermit>,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (mut sink, mut incoming) = websocket.split();
    let mut source = Source::new(&state, subscription);
    while send_sample(&state.cancel, &mut source, &mut sink, &mut incoming).await {}
    let _ = tokio::time::timeout(Duration::from_millis(250), sink.close()).await;
}
async fn send_sample<
    S: futures::Sink<Message> + Unpin,
    I: futures::Stream<Item = Result<Message, hyper_tungstenite::tungstenite::Error>> + Unpin,
>(
    cancel: &CancellationToken,
    source: &mut Source,
    sink: &mut S,
    incoming: &mut I,
) -> bool {
    // Ping/Pong handling must not cancel a pending initial snapshot or interval tick.
    let next = source.next();
    tokio::pin!(next);
    loop {
        let (message, data_frame) = tokio::select! {
                        _ = cancel.cancelled() => return false,
        _data=&mut next=>match data_message(_data){Some(message)=>(message,true),None=>return false},
                        _received = incoming.next() => match _received {
                            Some(Ok(Message::Ping(bytes))) => (Message::Pong(bytes), false),
                            Some(Ok(Message::Pong(_))) => continue,
                            _ => return false,
                        },
                    };
        let sent = send(sink, message).await;
        if !sent || data_frame {
            return sent;
        }
    }
}
fn data_message(result: io::Result<Bytes>) -> Option<Message> {
    match result {
        Ok(data) => Some(Message::Text(
            String::from_utf8(data.to_vec()).expect("JSON UTF8").into(),
        )),
        Err(error) if error.kind() == io::ErrorKind::FileTooLarge => {
            Some(Message::Close(Some(CloseFrame {
                code: CloseCode::Size,
                reason: "response exceeds 32 MiB".into(),
            })))
        }
        Err(_) => None,
    }
}
async fn send<S: futures::Sink<Message> + Unpin>(sink: &mut S, message: Message) -> bool {
    let closing = message.is_close();
    matches!(
        tokio::time::timeout(Duration::from_secs(5), sink.send(message)).await,
        Ok(Ok(()))
    ) && !closing
}

pub async fn http(
    state: Arc<ApiState>,
    sender: mpsc::Sender<Result<hyper::body::Frame<Bytes>, io::Error>>,
    subscription: Subscription,
    connection: CancellationToken,
    _permit: OwnedSemaphorePermit,
) {
    let mut source = Source::new(&state, subscription);
    loop {
        let data = tokio::select! {
            _ = state.cancel.cancelled() => break,
            _ = sender.closed() => return,
            _data = source.next() => match _data { Ok(data) => data, Err(_) => break },
        };
        if !send_line(&sender, data).await {
            break;
        }
    }
    connection.cancel();
}

async fn send_line(
    sender: &mpsc::Sender<Result<hyper::body::Frame<Bytes>, io::Error>>,
    data: Bytes,
) -> bool {
    let mut line = Vec::with_capacity(data.len() + 1);
    line.extend_from_slice(&data);
    line.push(b'\n');
    matches!(
        tokio::time::timeout(
            Duration::from_secs(5),
            sender.send(Ok(hyper::body::Frame::data(line.into())))
        )
        .await,
        Ok(Ok(()))
    )
}

#[cfg(test)]
mod tests;
