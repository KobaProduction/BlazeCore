use tokio::sync::oneshot;

pub(crate) struct Request {
    pub expected_generation: u64,
    pub operation: Operation,
    pub reply: oneshot::Sender<Outcome>,
}

pub(crate) enum Operation {
    Files,
    Change(Change, Mode),
    Inspect,
    Save,
}

pub(crate) use crate::config::runtime_change::Change;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    Apply,
    Switch(crate::config::runtime_change::FlowPolicy),
    Validate,
    Preview,
}

pub(crate) enum Outcome {
    Report(serde_json::Value),
    RestartRequired(Vec<String>),
    Applied(u64),
    Rejected,
    Stale,
}
