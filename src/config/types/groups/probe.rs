use super::{GroupType, UrlTestConfig};
use crate::control::probes::ProbeQuery;
use serde::{Serialize, Serializer, ser::SerializeMap};
use std::io;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProbeStrategy {
    #[default]
    UrlTest,
    RoundRobin,
    Fallback,
    LeastLoad,
}

impl GroupType {
    pub(crate) fn choice_kind(&self) -> blazecore_domain::graph::ChoiceKind {
        use blazecore_domain::graph::ChoiceKind;
        match self {
            Self::RoundRobin => ChoiceKind::RoundRobin,
            Self::Selector => ChoiceKind::Manual,
            Self::UrlTest(config)
                if config.strategy == ProbeStrategy::UrlTest && config.fallback.is_none() =>
            {
                ChoiceKind::BestEffort
            }
            Self::UrlTest(_) => ChoiceKind::Automatic,
        }
    }
}

impl Serialize for GroupType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let kind = match self {
            Self::RoundRobin => "round-robin",
            Self::Selector => "selector",
            Self::UrlTest(config) => return config.serialize(serializer),
        };
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry("type", kind)?;
        map.end()
    }
}

impl Serialize for UrlTestConfig {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("type", &self.strategy)?;
        map.serialize_entry("url", &self.url)?;
        map.serialize_entry("interval", &self.interval)?;
        map.serialize_entry("timeout", &self.timeout)?;
        map.serialize_entry("lazy", &self.lazy)?;
        if self.strategy == ProbeStrategy::UrlTest {
            map.serialize_entry("tolerance", &self.tolerance)?;
        }
        if let Some(name) = &self.fallback {
            map.serialize_entry("fallback", name)?;
        }
        if let Some(status) = &self.expected_status {
            map.serialize_entry("expected_status", status)?;
        }
        map.end()
    }
}

const MAX_EXPECTED_STATUS_BYTES: usize = 512;

impl UrlTestConfig {
    pub(crate) fn expected(&self) -> &str {
        self.expected_status.as_deref().unwrap_or("200-299")
    }

    pub(super) fn probe_query(&self) -> io::Result<ProbeQuery> {
        let expected = self.expected();
        if expected.len() > MAX_EXPECTED_STATUS_BYTES || expected.trim().is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected_status must be nonempty and at most 512 bytes",
            ));
        }
        ProbeQuery::parse(
            &std::collections::HashMap::from([
                ("url".into(), self.url.clone()),
                ("timeout".into(), self.timeout.to_string()),
                ("expected".into(), expected.to_owned()),
            ]),
            true,
        )
    }

    pub(crate) fn status_ranges(&self) -> io::Result<Vec<(u16, u16)>> {
        Ok(self.probe_query()?.into_ranges())
    }
}
