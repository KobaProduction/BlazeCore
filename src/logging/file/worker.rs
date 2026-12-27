use super::*;
struct Job {
    line: Option<Box<str>>,
    shutting_down: bool,
}
impl Job {
    fn perform(&self, writer: &mut impl Write) -> io::Result<()> {
        match &self.line {
            Some(line) => writer.write_all(line.as_bytes()),
            None => writer.flush(),
        }
    }
}
impl Shared {
    fn next(&self) -> Job {
        loop {
            let mut state = self.state.lock();
            let flush_progress = state.needs_flush();
            let shutting_down = state.closing && state.queue.is_empty();
            let line = if flush_progress || shutting_down {
                None
            } else if let Some(line) = state.queue.pop_front() {
                Some(line)
            } else {
                self.changed.wait(&mut state);
                continue;
            };
            return Job {
                line,
                shutting_down,
            };
        }
    }
    fn account(&self, job: Job, result: io::Result<()>) -> Outcome {
        let mut state = self.state.lock();
        let Job {
            line,
            shutting_down,
        } = job;
        let flush_completed = state.record(line, &result);
        if result.is_err() {
            state.stats.io_errors += 1;
            state.closing = true;
            discard_queue(&mut state);
        }
        let outcome = Outcome {
            stats: state.stats,
            should_finish: shutting_down || result.is_err(),
            flush_completed,
        };
        self.changed.notify_all();
        outcome
    }
}
impl State {
    fn needs_flush(&self) -> bool {
        // Acknowledge progress before the next write can stall. Keeping only
        // the highest target must not postpone earlier callers' barriers.
        self.flush_target.is_some()
            && self
                .flushed_through
                .is_none_or(|count| count < self.stats.written_records)
    }
    fn record(&mut self, line: Option<Box<str>>, result: &io::Result<()>) -> bool {
        let flush_completed = line.is_none()
            && self
                .flush_target
                .is_some_and(|target| target <= self.stats.written_records);
        if let Some(line) = line {
            self.stats.pending_records -= 1;
            self.stats.pending_bytes -= line.len();
            if result.is_ok() {
                self.stats.written_records += 1;
            } else {
                self.stats.dropped_records += 1;
            }
        } else if result.is_ok() {
            self.flushed_through = Some(self.stats.written_records);
            if flush_completed {
                self.flush_target = None;
            }
        }
        flush_completed
    }
}
struct Outcome {
    stats: FileLogStats,
    should_finish: bool,
    flush_completed: bool,
}
pub(super) fn run_worker(shared: Arc<Shared>, mut writer: impl Write) {
    let mut reported_health = (0, 0, 0);
    let mut last_report = Instant::now();
    loop {
        let job = shared.next();
        let result = job.perform(&mut writer);
        let outcome = shared.account(job, result);
        if let Some(health) = outcome.report(reported_health, last_report) {
            report_health(outcome.stats);
            reported_health = health;
            last_report = Instant::now();
        }
        if outcome.should_finish {
            drop(writer);
            shared.state.lock().finished = true;
            shared.changed.notify_all();
            return;
        }
    }
}
impl Outcome {
    fn report(
        &self,
        reported_health: (u64, u64, u64),
        last_report: Instant,
    ) -> Option<(u64, u64, u64)> {
        let stats = self.stats;
        let health = (
            stats.dropped_records,
            stats.truncated_records,
            stats.io_errors,
        );
        let report = health != reported_health
            && (self.should_finish
                || self.flush_completed
                || last_report.elapsed() >= Duration::from_secs(1));
        report.then_some(health)
    }
}
