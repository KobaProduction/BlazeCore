//! An append-only index provides stable cursors even as new identities arrive.
use super::{Counters, Registry, Series};
use serde::{Deserialize, Serialize, Serializer};
use std::collections::HashMap;

#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Dimensions {
    pub subject_id: Option<String>,
    pub device_id: Option<String>,
    pub peer_id: Option<String>,
    pub inbound_tag: Option<String>,
    pub protocol: Option<String>,
    pub server_id: Option<String>,
}

impl Dimensions {
    pub(crate) fn matches(&self, filter: &Self) -> bool {
        let matches = |a: &Option<String>, b: &Option<String>| b.is_none() || a == b;
        matches(&self.subject_id, &filter.subject_id)
            && matches(&self.device_id, &filter.device_id)
            && matches(&self.peer_id, &filter.peer_id)
            && matches(&self.inbound_tag, &filter.inbound_tag)
            && matches(&self.protocol, &filter.protocol)
            && matches(&self.server_id, &filter.server_id)
    }

    fn bucket(&self, by: Group) -> (Option<&str>, Option<&str>) {
        match by {
            Group::Total | Group::Detail => (None, None),
            Group::Subject => (self.subject_id.as_deref(), None),
            Group::Device => (self.subject_id.as_deref(), self.device_id.as_deref()),
            Group::Peer => (self.server_id.as_deref(), self.peer_id.as_deref()),
            Group::Inbound => (self.inbound_tag.as_deref(), None),
            Group::Protocol => (self.protocol.as_deref(), None),
            Group::Server => (self.server_id.as_deref(), None),
        }
    }

    fn group(&self, by: Group) -> Self {
        let mut key = Self::default();
        match by {
            Group::Total => (),
            Group::Detail => return self.clone(),
            Group::Subject => key.subject_id.clone_from(&self.subject_id),
            Group::Device => {
                key.subject_id.clone_from(&self.subject_id);
                key.device_id.clone_from(&self.device_id);
            }
            Group::Peer => {
                key.server_id.clone_from(&self.server_id);
                key.peer_id.clone_from(&self.peer_id);
            }
            Group::Inbound => key.inbound_tag.clone_from(&self.inbound_tag),
            Group::Protocol => key.protocol.clone_from(&self.protocol),
            Group::Server => key.server_id.clone_from(&self.server_id),
        }
        key
    }
}

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Group {
    #[default]
    Total,
    Detail,
    Subject,
    Device,
    Peer,
    Inbound,
    Protocol,
    Server,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Query {
    pub epoch: Option<String>,
    pub generation: Option<u64>,
    pub group_by: Group,
    pub filter: Dimensions,
    pub after: usize,
    pub limit: Option<usize>,
}

#[derive(Serialize)]
pub(crate) struct Page {
    pub group_by: Group,
    pub rows: Vec<Row>,
    pub next_after: Option<usize>,
    pub complete: bool,
}

#[derive(Serialize)]
pub(crate) struct Row {
    pub id: usize,
    #[serde(flatten)]
    pub key: Dimensions,
    #[serde(flatten)]
    pub metrics: Metrics,
}

#[derive(Serialize, Debug, Clone, Copy)]
pub(crate) struct Speed {
    #[serde(serialize_with = "decimal")]
    pub uplink_bytes_per_second: u64,
    #[serde(serialize_with = "decimal")]
    pub downlink_bytes_per_second: u64,
}

#[derive(Clone, Copy, PartialEq, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Basis {
    RelayPayload,
    InnerIp,
    Mixed,
}

#[derive(Serialize)]
pub(crate) struct Metrics {
    pub byte_basis: Basis,
    #[serde(serialize_with = "decimal")]
    pub uplink_bytes: u64,
    #[serde(serialize_with = "decimal")]
    pub downlink_bytes: u64,
    pub active_connections: Option<u64>,
    pub last_activity_ms: Option<u64>,
    pub rate: Option<Speed>,
}

fn decimal<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

impl Metrics {
    fn merge(&mut self, other: Self) {
        if self.byte_basis != other.byte_basis {
            self.byte_basis = Basis::Mixed;
        }
        self.uplink_bytes = self.uplink_bytes.saturating_add(other.uplink_bytes);
        self.downlink_bytes = self.downlink_bytes.saturating_add(other.downlink_bytes);
        self.last_activity_ms = self.last_activity_ms.max(other.last_activity_ms);
        self.active_connections = self
            .active_connections
            .zip(other.active_connections)
            .map(|(a, b)| a.saturating_add(b));
        self.rate = self.rate.zip(other.rate).map(|(a, b)| Speed {
            uplink_bytes_per_second: a
                .uplink_bytes_per_second
                .saturating_add(b.uplink_bytes_per_second),
            downlink_bytes_per_second: a
                .downlink_bytes_per_second
                .saturating_add(b.downlink_bytes_per_second),
        });
    }
}

impl Registry {
    pub(crate) fn query(&self, query: &Query) -> Page {
        let index = self.index.read();
        let mut page = Page {
            group_by: query.group_by,
            rows: Vec::new(),
            next_after: None,
            complete: !index.incomplete,
        };
        let limit = query.limit.unwrap_or(256);
        if query.group_by == Group::Detail {
            page.details(&index.rows, query, limit);
            return page;
        }
        let rows = index.rows.clone();
        drop(index);
        page.aggregate(&rows, query, limit);
        page
    }
}

impl Page {
    fn details(&mut self, rows: &[Series], query: &Query, limit: usize) {
        for (i, (key, counters)) in rows.iter().enumerate().skip(query.after) {
            if !key.matches(&query.filter) {
                continue;
            }
            if self.rows.len() == limit {
                self.next_after = self.rows.last().map(|row| row.id);
                break;
            }
            self.rows.push(Row {
                id: i + 1,
                key: key.as_ref().clone(),
                metrics: counters.sample(key.server_id.is_some()),
            });
        }
    }

    fn aggregate(&mut self, rows: &[Series], query: &Query, limit: usize) {
        let mut seen = HashMap::new();
        for (i, (key, counters)) in rows.iter().enumerate() {
            if !key.matches(&query.filter) {
                continue;
            }
            let id = *seen.entry(key.bucket(query.group_by)).or_insert(i + 1);
            if id > query.after {
                self.add(key, id, counters, limit);
            }
        }
        if query.group_by == Group::Total && self.rows.is_empty() && query.after == 0 {
            self.add(&Dimensions::default(), 1, &Counters::default(), limit);
        }
    }

    fn add(&mut self, key: &Dimensions, id: usize, counters: &Counters, limit: usize) {
        let sample = || counters.sample(key.server_id.is_some());
        match self.rows.binary_search_by_key(&id, |row| row.id) {
            Ok(pos) => self.rows[pos].metrics.merge(sample()),
            Err(_) if self.rows.len() < limit => self.rows.push(Row {
                id,
                key: key.group(self.group_by),
                metrics: sample(),
            }),
            Err(_) => self.next_after = self.rows.last().map(|row| row.id),
        }
    }
}
