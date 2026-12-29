//! Selection over the same generation-fenced samples used by URL testing.
//! A preview never rotates a group. Callers hold the group lock through reservation.
use super::{Candidates, Health, Policy, SelectionState};
use std::time::Instant;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    Latency,
    RoundRobin,
    Priority,
    LeastLoad,
}

#[derive(Clone, Copy)]
pub struct Balancer<'a> {
    pub policy: Policy,
    pub strategy: Strategy,
    pub fallback: Option<&'a str>,
}

struct Ranking<'a> {
    state: &'a SelectionState,
    plan: Balancer<'a>,
    now: Instant,
    cursor: usize,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    tier: u8,
    cost: usize,
    order: usize,
}

impl Ranking<'_> {
    fn tier(&self, name: &str) -> Option<u8> {
        let reserve = u8::from(self.plan.fallback == Some(name));
        match self.state.health(self.plan.policy, name, self.now) {
            Health::Healthy => Some(reserve),
            Health::Unprobed => Some(2 + reserve),
            Health::Stale | Health::Dead => None,
        }
    }

    fn rank(&self, index: usize, name: &str, load: &impl Fn(&str) -> usize) -> Option<Rank> {
        let tier = self.tier(name)?;
        let rotated = index.wrapping_sub(self.cursor);
        let (cost, order) = match self.plan.strategy {
            Strategy::Latency => {
                let delay = self.state.sample_delay(name, self.plan.policy, self.now);
                (usize::from(delay.unwrap_or(u16::MAX)), index)
            }
            Strategy::Priority => (0, index),
            Strategy::RoundRobin => (0, rotated),
            Strategy::LeastLoad => (load(name), rotated),
        };
        Some(Rank { tier, cost, order })
    }

    fn retain(&self, name: &str, best: &Rank) -> bool {
        if self.plan.strategy != Strategy::Latency || self.tier(name) != Some(best.tier) {
            return false;
        }
        let limit = best.cost + usize::from(self.plan.policy.tolerance);
        self.state
            .sample_delay(name, self.plan.policy, self.now)
            .is_some_and(|delay| usize::from(delay) <= limit)
    }

    fn best(
        &self,
        candidates: Candidates<'_>,
        load: impl Fn(&str) -> usize,
    ) -> Option<(Rank, usize)> {
        candidates
            .members
            .iter()
            .enumerate()
            .filter(|(_, name)| candidates.eligible.contains(name.as_str()))
            .filter_map(|(i, name)| Some((self.rank(i, name, &load)?, i)))
            .min()
    }
}

impl SelectionState {
    fn ranked(
        &self,
        plan: Balancer<'_>,
        candidates: Candidates<'_>,
        udp: bool,
        now: Instant,
        load: impl Fn(&str) -> usize,
    ) -> Option<usize> {
        let slot = usize::from(udp);
        let ranking = Ranking {
            state: self,
            plan,
            now,
            cursor: self.next[slot],
        };
        let (best, index) = ranking.best(candidates, load)?;
        let incumbent = self.incumbent[slot]
            .as_ref()
            .filter(|name| candidates.eligible.contains(name.as_str()))
            .filter(|name| ranking.retain(name, &best));
        Some(
            incumbent
                .and_then(|name| candidates.members.iter().position(|v| v == name))
                .unwrap_or(index),
        )
    }

    pub fn preview(
        &self,
        plan: Balancer<'_>,
        candidates: Candidates<'_>,
        udp: bool,
        now: Instant,
        load: impl Fn(&str) -> usize,
    ) -> Option<String> {
        if plan.strategy == Strategy::Latency && plan.fallback.is_none() {
            return self.peek(plan.policy, candidates, udp, now);
        }
        let index = self.ranked(plan, candidates, udp, now, load)?;
        Some(candidates.members[index].clone())
    }

    pub fn select(
        &mut self,
        plan: Balancer<'_>,
        candidates: Candidates<'_>,
        udp: bool,
        now: Instant,
        load: impl Fn(&str) -> usize,
    ) -> Option<String> {
        if plan.strategy == Strategy::Latency && plan.fallback.is_none() {
            return self.choose(plan.policy, candidates, udp, now);
        }
        let index = self.ranked(plan, candidates, udp, now, load)?;
        let selected = &candidates.members[index];
        let slot = usize::from(udp);
        self.next[slot] = index + 1;
        if plan.strategy == Strategy::Latency {
            self.incumbent[slot] = Some(selected.clone());
        }
        Some(selected.clone())
    }
}
