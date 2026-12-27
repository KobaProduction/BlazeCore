//! Three-valued predicate truth and ordered rule evaluation policy.
/// Routing DNS is independent of the outbound's target resolution.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DomainStrategy {
    #[default]
    AsIs,
    IpIfNonMatch,
    IpOnDemand,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Match,
    Miss,
    Unknown { may_resolve: bool },
}

impl Outcome {
    pub fn any(values: impl Iterator<Item = Self>) -> Self {
        Self::combine(values, false)
    }

    pub fn all(values: impl Iterator<Item = Self>) -> Self {
        Self::combine(values, true)
    }

    fn merge_unknown(self, next: Self) -> Self {
        match (self, next) {
            (Self::Unknown { may_resolve: true }, _) => self,
            (_, Self::Unknown { .. }) => next,
            _ => self,
        }
    }

    pub fn negate(self) -> Self {
        match self {
            Self::Match => Self::Miss,
            Self::Miss => Self::Match,
            unknown => unknown,
        }
    }

    pub fn combine(values: impl Iterator<Item = Self>, and: bool) -> Self {
        let decisive = if and { Self::Miss } else { Self::Match };
        let mut fallback = decisive.negate();
        for value in values {
            if value == decisive {
                return decisive;
            }
            fallback = fallback.merge_unknown(value);
        }
        fallback
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleEvaluation {
    pub outcome: Outcome,
    pub no_resolve: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleStep {
    Select,
    Skip,
    ResolveSameRule,
}

impl RuleEvaluation {
    pub fn step(self) -> RuleStep {
        match self.outcome {
            Outcome::Match => RuleStep::Select,
            Outcome::Unknown { may_resolve: true } if !self.no_resolve => RuleStep::ResolveSameRule,
            _ => RuleStep::Skip,
        }
    }
}

#[cfg(test)]
mod tests;
