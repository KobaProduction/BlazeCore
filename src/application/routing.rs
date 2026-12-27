//! First-match orchestration over caller-owned routing facts and resolution.
use std::future::Future;

use blazecore_domain::routing::{DomainStrategy, Outcome, RuleEvaluation, RuleStep};

pub trait RouteContext {
    type Error;

    fn rule_count(&self) -> usize;
    fn strategy(&self) -> DomainStrategy;
    fn fallback(&self) -> Option<usize>;
    fn evaluate_rule(&mut self, index: usize) -> RuleEvaluation;
    fn resolve_target(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send;
}

pub async fn match_rule<C: RouteContext>(context: &mut C) -> Result<Option<usize>, C::Error> {
    let strategy = context.strategy();
    let result = pass(context, strategy == DomainStrategy::IpOnDemand).await?;
    if result.is_none() && strategy == DomainStrategy::IpIfNonMatch {
        return Ok(pass(context, true).await?.or_else(|| context.fallback()));
    }
    Ok(result.or_else(|| context.fallback()))
}

async fn pass<C: RouteContext>(context: &mut C, resolve: bool) -> Result<Option<usize>, C::Error> {
    let count = context.fallback().unwrap_or_else(|| context.rule_count());
    for index in 0..count {
        let evaluation = context.evaluate_rule(index);
        match evaluation.step() {
            RuleStep::Select => return Ok(Some(index)),
            RuleStep::ResolveSameRule if resolve => {
                context.resolve_target().await?;
                let evaluation = context.evaluate_rule(index);
                if evaluation.outcome == Outcome::Match {
                    return Ok(Some(index));
                }
            }
            RuleStep::Skip | RuleStep::ResolveSameRule => {}
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests;
