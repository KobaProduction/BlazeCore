use super::*;
struct Observation {
    progress: (Option<Flight>, bool),
    remaining: u8,
    expiry: Option<Pin<Box<Sleep>>>,
    deadline: Instant,
}
impl QuicInitialRepeat {
    pub(super) fn observe_sent(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        accepted_at: Option<Instant>,
    ) -> Option<Instant> {
        if matches!(
            self.window,
            RepeatWindow::Closed | RepeatWindow::FirstWriteFailed
        ) {
            return None;
        }
        let observation = self.observe(bytes, accepted_at)?;
        if Instant::now() >= observation.deadline {
            return None;
        }
        self.continue_window(cx, observation)
    }
    fn continue_window(
        &mut self,
        cx: &mut Context<'_>,
        observation: Observation,
    ) -> Option<Instant> {
        let Observation {
            progress: (flight, repeat),
            remaining,
            expiry,
            deadline,
        } = observation;
        if remaining > 1
            && let Some(flight) = flight
        {
            self.window = RepeatWindow::Open {
                expiry: expiry.unwrap_or_else(|| Box::pin(sleep_until(deadline))),
                remaining: remaining - 1,
                flight,
            };
            self.poll_expiry(cx);
        }
        repeat.then_some(deadline)
    }
    fn observe(&mut self, bytes: &[u8], accepted_at: Option<Instant>) -> Option<Observation> {
        let budget = self.strategy.quic_repeat_budget()?;
        match std::mem::replace(&mut self.window, RepeatWindow::Closed) {
            RepeatWindow::First(_) => Some(self.first_observation(bytes, budget, accepted_at)),
            RepeatWindow::Open {
                expiry,
                remaining,
                flight,
            } if Instant::now() < expiry.deadline() => {
                let deadline = expiry.deadline();
                Some(Observation {
                    progress: flight.sent(bytes),
                    remaining,
                    expiry: Some(expiry),
                    deadline,
                })
            }
            _ => None,
        }
    }
    fn first_observation(
        &mut self,
        bytes: &[u8],
        budget: QuicRepeatBudget,
        accepted_at: Option<Instant>,
    ) -> Observation {
        self.remaining_repeat_payload_bytes = budget
            .max_repeat_payload_bytes()
            .map(|limit| limit.as_bytes());
        let start = accepted_at.unwrap_or_else(Instant::now);
        let deadline = start + Duration::from_millis(u64::from(budget.repeat_window_ms()));
        Observation {
            progress: self.first_sent(bytes),
            remaining: budget.max_initial_datagrams(),
            expiry: None,
            deadline,
        }
    }

    fn first_sent(&self, bytes: &[u8]) -> (Option<Flight>, bool) {
        match RepeatInitial::start(bytes) {
            Some(progress) => {
                if matches!(self.strategy, DatagramStrategy::UdpInitialRepeat(_)) {
                    self.note(NoteEvent::Classified(InitialProtocol::Quic));
                }
                Flight::first(progress, bytes)
            }
            None => {
                self.note(NoteEvent::Skipped);
                (None, false)
            }
        }
    }
}
