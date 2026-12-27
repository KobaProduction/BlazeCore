use super::super::RepeatStatus;
use super::*;

struct Accepted<'a> {
    bytes: &'a [u8],
    accepted_at: Instant,
    deadline: Option<Instant>,
}

impl DtlsFlightRepeat {
    pub(super) fn accept_original(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[u8],
        accepted_at: Instant,
    ) {
        match std::mem::replace(&mut self.state, State::Done) {
            State::First => self.first_accepted(cx, bytes, accepted_at),
            State::Collecting(flight) => self.continue_flight(cx, flight, bytes, accepted_at),
            State::AwaitVerify(mut cold) => {
                if cold.preserves_late_original(bytes) {
                    self.state = State::AwaitVerify(cold);
                } else {
                    self.close_watch();
                }
            }
            State::AwaitCookie(mut watch) => {
                if watch.cold.preserves_late_original(bytes) {
                    self.state = State::AwaitCookie(watch);
                } else {
                    self.first_cookie_accepted(cx, watch, bytes, accepted_at);
                }
            }
            other => self.state = other,
        }
    }

    fn first_accepted(&mut self, cx: &mut Context<'_>, bytes: &[u8], accepted_at: Instant) {
        let deadline = self
            .budget
            .effective_window_ms()
            .map(|ms| accepted_at + Duration::from_millis(u64::from(ms)));
        self.start_hello(
            cx,
            Accepted {
                bytes,
                accepted_at,
                deadline,
            },
            None,
        );
    }

    fn first_cookie_accepted(
        &mut self,
        cx: &mut Context<'_>,
        watch: CookieWatch,
        bytes: &[u8],
        accepted_at: Instant,
    ) {
        let deadline = self
            .expiry
            .as_ref()
            .expect("cookie watch deadline")
            .deadline();
        if !self.has_time(accepted_at, deadline) {
            return;
        }
        self.start_hello(
            cx,
            Accepted {
                bytes,
                accepted_at,
                deadline: Some(deadline),
            },
            Some(watch),
        );
    }
    fn has_time(&mut self, at: Instant, deadline: Instant) -> bool {
        if at < deadline {
            return true;
        }
        self.close_watch();
        self.note(NoteEvent::Repeat(RepeatStatus::Expired));
        false
    }
    fn start_hello(
        &mut self,
        cx: &mut Context<'_>,
        accepted: Accepted<'_>,
        cookie: Option<CookieWatch>,
    ) {
        let identity = match self.classify(accepted.bytes, cookie.as_ref()) {
            Some(DtlsClientHelloStart::Complete(hello)) => {
                self.should_watch_cookie(&cookie).then(|| hello.identity())
            }
            Some(DtlsClientHelloStart::Assembled(identity)) => {
                identity.filter(|_| self.should_watch_cookie(&cookie))
            }
            Some(DtlsClientHelloStart::Fragmented(hello)) => {
                return self.collect(cx, accepted, cookie, hello);
            }
            None => return self.skip_flight(),
        };
        self.complete_single(cx, accepted, identity, cookie);
    }

    fn classify<'a>(
        &self,
        bytes: &'a [u8],
        cookie: Option<&CookieWatch>,
    ) -> Option<DtlsClientHelloStart<'a>> {
        let allow_fragments = self.budget.max_initial_datagrams() > 1;
        match cookie {
            None => DtlsClientHelloFlight::start(bytes, allow_fragments),
            Some(watch) => {
                DtlsClientHelloFlight::start_cookie(bytes, watch.check(), allow_fragments)
            }
        }
    }
    fn collect(
        &mut self,
        cx: &mut Context<'_>,
        accepted: Accepted<'_>,
        cookie: Option<CookieWatch>,
        hello: DtlsClientHelloFlight,
    ) {
        let Accepted {
            bytes,
            accepted_at,
            deadline,
        } = accepted;
        let deadline = deadline.expect("fragment collection has a window");
        let mut flight = Flight {
            hello,
            originals: Vec::with_capacity(usize::from(self.budget.max_initial_datagrams())),
            cookie,
        };
        flight.retain(bytes, accepted_at);
        self.arm_expiry(deadline);
        self.state = State::Collecting(flight);
        self.expire(cx);
    }
    fn skip_flight(&mut self) {
        self.close_watch();
        self.note(NoteEvent::Skipped);
    }
    fn should_watch_cookie(&self, cookie: &Option<CookieWatch>) -> bool {
        self.budget.repeat_after_cookie() && cookie.is_none()
    }

    fn complete_single(
        &mut self,
        cx: &mut Context<'_>,
        accepted: Accepted<'_>,
        identity: Option<DtlsIdentity>,
        cookie: Option<CookieWatch>,
    ) {
        let Accepted {
            bytes,
            accepted_at,
            deadline,
        } = accepted;
        if let Some(identity) = identity {
            self.watch_hello_verify(deadline, identity, [bytes]);
        } else {
            self.finish_hello(cookie);
        }
        self.emit_single(cx, bytes, accepted_at, deadline);
    }

    fn arm_expiry(&mut self, deadline: Instant) {
        self.expiry
            .get_or_insert_with(|| Box::pin(sleep_until(deadline)));
    }

    fn watch_hello_verify<'a>(
        &mut self,
        deadline: Option<Instant>,
        identity: DtlsIdentity,
        originals: impl IntoIterator<Item = &'a [u8]>,
    ) {
        self.arm_expiry(deadline.expect("cookie selection has a window"));
        self.state = State::AwaitVerify(Box::new(ColdEvidence::new(identity, originals)));
    }

    fn continue_flight(
        &mut self,
        cx: &mut Context<'_>,
        mut flight: Flight,
        bytes: &[u8],
        accepted_at: Instant,
    ) {
        let deadline = self.expiry.as_ref().expect("fragment deadline").deadline();
        if !self.has_time(accepted_at, deadline) {
            return;
        }
        if flight
            .cookie
            .as_mut()
            .is_some_and(|watch| watch.cold.preserves_late_original(bytes))
        {
            self.state = State::Collecting(flight);
            return;
        }
        self.push_fragment(cx, flight, bytes, accepted_at);
    }
    fn push_fragment(
        &mut self,
        cx: &mut Context<'_>,
        mut flight: Flight,
        bytes: &[u8],
        accepted_at: Instant,
    ) {
        let deadline = self.expiry.as_ref().expect("fragment deadline").deadline();
        let check = flight.cookie.as_ref().map(CookieWatch::check);
        let progress = flight.hello.push(bytes, check);
        if !self.has_time(Instant::now(), deadline) {
            return;
        }
        match progress {
            Some(DtlsClientHelloProgress::Complete(hello)) => {
                let watch = self.should_watch_cookie(&flight.cookie);
                let identity = watch.then(|| hello.identity());
                flight.retain(bytes, accepted_at);
                self.emit_complete(cx, flight, deadline, identity);
            }
            Some(DtlsClientHelloProgress::Duplicate) => self.state = State::Collecting(flight),
            Some(DtlsClientHelloProgress::Incomplete) => {
                self.retain_fragment(cx, flight, bytes, accepted_at)
            }
            None => self.skip_flight(),
        }
    }
    fn retain_fragment(
        &mut self,
        cx: &mut Context<'_>,
        mut flight: Flight,
        bytes: &[u8],
        accepted_at: Instant,
    ) {
        if flight.originals.len() + 1 >= usize::from(self.budget.max_initial_datagrams()) {
            return self.skip_flight();
        }
        flight.retain(bytes, accepted_at);
        self.state = State::Collecting(flight);
        self.expire(cx);
    }

    fn emit_complete(
        &mut self,
        cx: &mut Context<'_>,
        flight: Flight,
        deadline: Instant,
        identity: Option<DtlsIdentity>,
    ) {
        let Flight {
            originals, cookie, ..
        } = flight;
        if let Some(identity) = identity {
            self.watch_hello_verify(
                Some(deadline),
                identity,
                originals.iter().map(|original| original.payload.as_ref()),
            );
        } else {
            self.finish_hello(cookie);
        }
        for original in originals {
            self.emit_retained(cx, original, deadline);
        }
    }
}
