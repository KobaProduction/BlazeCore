//! Adapter for one group. Hold its selection lock until the winning member
//! has been reserved, including connections whose dial has not completed yet.
use super::{
    AutomaticGroup, Candidates, HashSet, Instant, ProbeStrategy, UrlTestConfig, is_background,
};
use blazecore_domain::balance::{Balancer, Strategy};
use std::collections::HashMap;
use std::io;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

type Reserved = (String, Option<Arc<LoadLease>>);

pub(super) type Loads = HashMap<String, Arc<AtomicUsize>>;

#[derive(Debug)]
pub(crate) struct LoadLease(Arc<AtomicUsize>);

impl Drop for LoadLease {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) fn validate_members(config: &UrlTestConfig, members: &[String]) -> io::Result<()> {
    if members.is_empty() || members.iter().collect::<HashSet<_>>().len() != members.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "automatic selection requires nonempty, distinct members",
        ));
    }
    if let Some(name) = &config.fallback
        && (members.len() < 2 || !members.contains(name))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "fallback must identify a group member alongside at least one primary",
        ));
    }
    Ok(())
}

impl AutomaticGroup {
    pub(super) fn new(config: UrlTestConfig, members: Vec<String>) -> io::Result<Self> {
        let expected = config.status_ranges()?;
        let mut loads = Loads::new();
        if config.strategy == ProbeStrategy::LeastLoad {
            for member in &members {
                loads.insert(member.clone(), Arc::default());
            }
        }
        Ok(Self {
            config,
            members,
            expected,
            loads,
            state: Default::default(),
            history: Default::default(),
        })
    }

    fn plan(&self) -> Balancer<'_> {
        let strategy = match self.config.strategy {
            ProbeStrategy::UrlTest => Strategy::Latency,
            ProbeStrategy::RoundRobin => Strategy::RoundRobin,
            ProbeStrategy::Fallback => Strategy::Priority,
            ProbeStrategy::LeastLoad => Strategy::LeastLoad,
        };
        Balancer {
            policy: self.policy(),
            strategy,
            fallback: self.config.fallback.as_deref(),
        }
    }

    pub(crate) fn active_load(&self, name: &str) -> usize {
        self.loads
            .get(name)
            .map_or(0, |load| load.load(Ordering::Relaxed))
    }

    fn candidates<'a>(&'a self, eligible: &'a HashSet<&'a str>) -> Candidates<'a> {
        Candidates {
            members: &self.members,
            eligible,
        }
    }

    pub(crate) fn peek(&self, eligible: &HashSet<&str>, udp: bool) -> Option<String> {
        self.state.lock().preview(
            self.plan(),
            self.candidates(eligible),
            udp,
            Instant::now().into_std(),
            |name| self.active_load(name),
        )
    }

    pub(crate) fn member_available(&self, name: &str) -> bool {
        self.check_member(name, !is_background())
    }

    pub(crate) fn check_member(&self, name: &str, request_recheck: bool) -> bool {
        if self.config.strategy == ProbeStrategy::UrlTest && self.config.fallback.is_none() {
            return true;
        }
        let now = Instant::now().into_std();
        let mut state = self.state.lock();
        match state.health(self.policy(), name, now) {
            super::Health::Stale => {
                if request_recheck {
                    state.touch(true, now);
                }
                false
            }
            super::Health::Dead => false,
            _ => true,
        }
    }

    pub fn choose(&self, eligible: &HashSet<&str>, udp: bool) -> Option<String> {
        if is_background() {
            return self.peek(eligible, udp);
        }
        self.foreground(&mut self.state.lock(), eligible, udp)
    }

    pub(crate) fn select_for_flow(&self, eligible: &HashSet<&str>, udp: bool) -> Option<Reserved> {
        if is_background() {
            return self.peek(eligible, udp).map(|name| (name, None));
        }
        let mut state = self.state.lock();
        let name = self.foreground(&mut state, eligible, udp)?;
        let lease = self.reserve(&name);
        Some((name, lease))
    }

    fn foreground(
        &self,
        state: &mut super::SelectionState,
        eligible: &HashSet<&str>,
        udp: bool,
    ) -> Option<String> {
        let now = Instant::now().into_std();
        let selected = state.select(self.plan(), self.candidates(eligible), udp, now, |name| {
            self.active_load(name)
        });
        if selected.is_none() {
            state.touch(true, now);
        }
        selected
    }

    fn reserve(&self, name: &str) -> Option<Arc<LoadLease>> {
        let count = self.loads.get(name)?;
        count.fetch_add(1, Ordering::Relaxed);
        Some(Arc::new(LoadLease(count.clone())))
    }
}
