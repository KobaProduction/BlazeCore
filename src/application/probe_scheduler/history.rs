use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistorySample<T> {
    pub at: T,
    pub delay: u16,
}

pub struct History<T> {
    members: HashMap<String, MemberHistory<T>>,
}

impl<T> Default for History<T> {
    fn default() -> Self {
        Self {
            members: HashMap::new(),
        }
    }
}

impl<T: Copy> History<T> {
    pub fn record(&mut self, member: &str, url: &str, at: T, observation: Observation) {
        if let Some(history) = self.members.get_mut(member) {
            history.record(url, at, observation);
        } else {
            let mut history = MemberHistory::default();
            history.record(url, at, observation);
            self.members.insert(member.into(), history);
        }
    }

    pub fn member(&self, member: &str) -> Option<&MemberHistory<T>> {
        self.members.get(member)
    }

    pub fn len(&self) -> usize {
        self.members.len()
    }

    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }
}

pub struct MemberHistory<T> {
    pub alive: bool,
    pub samples: VecDeque<HistorySample<T>>,
    urls: RecentUrls<UrlHistory<T>>,
}

impl<T> Default for MemberHistory<T> {
    fn default() -> Self {
        Self {
            alive: false,
            samples: VecDeque::new(),
            urls: RecentUrls::default(),
        }
    }
}

pub struct UrlHistory<T> {
    pub alive: bool,
    pub samples: VecDeque<HistorySample<T>>,
}

impl<T: Copy> MemberHistory<T> {
    pub fn url(&self, url: &str) -> Option<&UrlHistory<T>> {
        self.urls.get(url)
    }

    pub fn urls(&self) -> impl Iterator<Item = (&str, &UrlHistory<T>)> {
        self.urls
            .entries
            .iter()
            .map(|(key, history)| (key.as_str(), history))
    }

    fn record(&mut self, url: &str, at: T, observation: Observation) {
        self.alive = observation.delay != 0;
        push_sample(
            &mut self.samples,
            HistorySample {
                at,
                delay: observation.delay,
            },
        );
        self.urls.update(url, |previous| {
            let mut samples = previous.map(|value| value.samples).unwrap_or_default();
            let alive = observation.satisfied;
            push_sample(
                &mut samples,
                HistorySample {
                    at,
                    delay: if alive { observation.delay } else { 0 },
                },
            );
            UrlHistory { alive, samples }
        });
    }
}

pub fn push_sample<T>(samples: &mut VecDeque<HistorySample<T>>, sample: HistorySample<T>) {
    if samples.len() == SAMPLE_LIMIT {
        samples.pop_front();
    }
    samples.push_back(sample);
}
