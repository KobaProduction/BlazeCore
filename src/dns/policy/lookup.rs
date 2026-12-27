use super::*;
use hickory_resolver::proto::op::ResponseCode;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::task::Poll;

type Work<T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send>>;
type Batch = Vec<Vec<Handle>>;

pub(super) trait Answer {
    fn usable(&self) -> bool;

    fn error_code(&self) -> Option<ResponseCode> {
        None
    }
}

impl Answer for Vec<SocketAddr> {
    fn usable(&self) -> bool {
        !self.is_empty()
    }
}

impl Answer for Vec<u8> {
    fn error_code(&self) -> Option<ResponseCode> {
        let message = crate::dns::message::decode(self).ok()?;
        (!message.metadata.truncation).then_some(message.metadata.response_code)
    }

    fn usable(&self) -> bool {
        let Ok(message) = crate::dns::message::decode(self) else {
            return false;
        };
        if message.metadata.truncation || message.metadata.response_code != ResponseCode::NoError {
            return false;
        }
        crate::dns::routes::usable_answer(&message)
    }
}

impl Pool {
    pub(super) fn batch(&self, name: &str, kind: Option<RecordType>) -> Batch {
        let mut list = self.select(name);
        list.retain(|candidate| candidate.accepts(kind));
        list.chunk_by(|a, b| a.key == b.key)
            .map(|group| group.iter().map(|c| c.resolver.clone()).collect())
            .collect()
    }

    pub(super) fn run<T, F>(&self, groups: Batch, start: F) -> Work<T>
    where
        T: Answer + Send + 'static,
        F: Fn(&Handle) -> Work<T> + Send + 'static,
    {
        if groups.is_empty() {
            return Box::pin(async { Err(io::ErrorKind::NotFound.into()) });
        }
        let resolver = self.candidates[0].resolver.clone();
        let epoch = resolver.network_epoch();
        let work = if self.policy.enable_parallel_query {
            parallel(groups, start)
        } else {
            serial(groups, start)
        };
        Box::pin(async move {
            let answer = work.await;
            if epoch != resolver.network_epoch() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            answer
        })
    }
}

// A truncated answer is provisional and may be replaced by an authoritative negative.
// Mixed DNS errors must not turn a transient failure into a cacheable NXDOMAIN.
fn merge<T: Answer>(state: &mut Option<io::Result<T>>, next: io::Result<T>) {
    if state
        .as_ref()
        .is_some_and(|r| r.as_ref().is_ok_and(Answer::usable))
    {
        return;
    }
    let Some(previous) = state.take() else {
        *state = Some(next);
        return;
    };
    *state = Some(match (previous, next) {
        (_, Ok(value)) if value.usable() => Ok(value),
        (Err(error), _) | (_, Err(error)) => Err(error),
        (Ok(previous), Ok(next)) => reconcile(previous, next),
    });
}

fn reconcile<T: Answer>(previous: T, next: T) -> io::Result<T> {
    match (previous.error_code(), next.error_code()) {
        (None, _) => Ok(next),
        (_, None) => Ok(previous),
        (a, b) if a == b => Ok(next),
        _ => Err(io::Error::other("conflicting DNS errors")),
    }
}

fn serial<T, F>(groups: Batch, start: F) -> Work<T>
where
    T: Answer + Send + 'static,
    F: Fn(&Handle) -> Work<T> + Send + 'static,
{
    Box::pin(async move {
        let mut failures = None;
        for candidate in groups.into_iter().flatten() {
            let result = start(&candidate).await;
            if result
                .as_ref()
                .is_err_and(|e| e.kind() == io::ErrorKind::Interrupted)
            {
                return result;
            }
            if result.as_ref().is_ok_and(Answer::usable) {
                return result;
            }
            merge(&mut failures, result);
        }
        failures.expect("nonempty DNS candidate group")
    })
}

struct Race<T> {
    pending: Vec<Work<T>>,
    result: Option<io::Result<T>>,
}

impl<T: Answer> Race<T> {
    fn poll_all(&mut self, cx: &mut std::task::Context<'_>) {
        self.pending.retain_mut(|future| {
            let Poll::Ready(value) = future.as_mut().poll(cx) else {
                return true;
            };
            merge(&mut self.result, value);
            false
        });
        if self.won() {
            self.pending.clear();
        }
    }

    fn won(&self) -> bool {
        self.result
            .as_ref()
            .is_some_and(|r| r.as_ref().is_ok_and(Answer::usable))
    }
}

fn parallel<T, F>(groups: Batch, start: F) -> Work<T>
where
    T: Answer + Send + 'static,
    F: Fn(&Handle) -> Work<T> + Send + 'static,
{
    let mut races: Vec<_> = groups
        .into_iter()
        .map(|group| Race {
            pending: group.iter().map(&start).collect(),
            result: None,
        })
        .collect();
    Box::pin(poll_fn(move |cx| {
        for race in &mut races {
            race.poll_all(cx);
        }
        preferred(&mut races)
    }))
}

fn preferred<T: Answer>(races: &mut [Race<T>]) -> Poll<io::Result<T>> {
    for race in races.iter_mut() {
        if !race.pending.is_empty() {
            return Poll::Pending;
        }
        if race.won() {
            return Poll::Ready(race.result.take().expect("successful DNS group"));
        }
    }
    let mut failures = None;
    for race in races {
        merge(
            &mut failures,
            race.result.take().expect("completed DNS group"),
        );
    }
    Poll::Ready(failures.expect("nonempty DNS groups"))
}
