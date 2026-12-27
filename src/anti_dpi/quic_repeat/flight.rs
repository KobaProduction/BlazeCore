use super::*;
pub(super) enum Flight {
    ClientHello {
        hello: Box<RepeatInitial>,
        previous: Option<RepeatRetryOriginal>,
        previous_version: Option<Box<RetryOriginal>>,
    },
    Retryable(RetryFlight),
}

pub(super) struct RepeatRetryOriginal {
    identity: RetryOriginal,
    token: Option<Box<[u8; 32]>>,
}

impl RepeatRetryOriginal {
    pub(super) fn from_first(bytes: &[u8]) -> Option<Self> {
        let (identity, token) = RetryOriginal::from_repeat_initial(bytes)?;
        Some(Self {
            identity,
            token: token.map(Box::new),
        })
    }

    fn matches(&self, bytes: &[u8]) -> bool {
        self.identity
            .matches_repeat_initial(bytes, self.token.as_deref())
    }
}

pub(super) struct RetryFlight {
    pub(super) original: RepeatRetryOriginal,
    pub(super) hello: Option<Box<RepeatInitial>>,
    pub(super) hint: Option<RetryHint>,
    pub(super) version_hint: Option<VersionNegotiationHint>,
    pub(super) previous_version: Option<Box<RetryOriginal>>,
}

impl Flight {
    pub(super) fn sent(self, bytes: &[u8]) -> (Option<Self>, bool) {
        if self.matches_previous(bytes) {
            return (Some(self), false);
        }
        match self {
            Self::ClientHello {
                previous: Some(ref original),
                ..
            } if original.matches(bytes) => (Some(self), false),
            Self::ClientHello {
                hello,
                previous,
                previous_version,
            } => Self::from_progress(hello.observe(bytes), previous, previous_version),
            Self::Retryable(flight) => flight.sent(bytes),
        }
    }
    fn matches_previous(&self, bytes: &[u8]) -> bool {
        let previous_version = match &self {
            Self::Retryable(flight) => &flight.previous_version,
            Self::ClientHello {
                previous_version, ..
            } => previous_version,
        };
        previous_version
            .as_ref()
            .is_some_and(|previous| previous.matches_cold_initial(bytes))
    }
    fn retryable(
        progress: RepeatProgress,
        original: RepeatRetryOriginal,
        previous_version: Option<Box<RetryOriginal>>,
    ) -> (Option<Self>, bool) {
        let (hello, repeat) = progress_parts(progress);
        (
            Some(Self::Retryable(RetryFlight {
                original,
                hello,
                hint: None,
                version_hint: None,
                previous_version,
            })),
            repeat,
        )
    }

    fn from_progress(
        progress: Option<RepeatProgress>,
        previous: Option<RepeatRetryOriginal>,
        previous_version: Option<Box<RetryOriginal>>,
    ) -> (Option<Self>, bool) {
        let Some(progress) = progress else {
            return (None, false);
        };
        let (hello, repeat) = progress_parts(progress);
        (
            hello.map(|hello| Self::ClientHello {
                hello,
                previous,
                previous_version,
            }),
            repeat,
        )
    }

    pub(super) fn first(progress: RepeatProgress, bytes: &[u8]) -> (Option<Self>, bool) {
        if let Some(original) = RepeatRetryOriginal::from_first(bytes) {
            return Self::retryable(progress, original, None);
        }
        Self::from_progress(Some(progress), None, None)
    }

    pub(super) fn observe_reply(&mut self, bytes: &[u8]) -> bool {
        match self {
            Self::ClientHello { hello, .. } => {
                hello.observe_server_initial(bytes);
                true
            }
            Self::Retryable(flight) => {
                if flight.observe_hint(bytes) {
                    return true;
                }
                let Some(next) = flight.resume_hello(bytes) else {
                    return false;
                };
                *self = next;
                true
            }
        }
    }
}
impl RetryFlight {
    fn resume_hello(&mut self, bytes: &[u8]) -> Option<Flight> {
        let mut hello = self.hello.take()?;
        hello.observe_server_initial(bytes);
        // A normal server reply ends hint eligibility. An existing
        // fragmented ClientHello can still finish.
        Some(Flight::ClientHello {
            hello,
            previous: None,
            previous_version: self.previous_version.take(),
        })
    }
    fn sent(self, bytes: &[u8]) -> (Option<Flight>, bool) {
        if self.original.matches(bytes) {
            return self.sent_original(bytes);
        }
        if let Some(hint) = self.hint {
            // Release the pre-Retry assembly before starting the new flight.
            drop(self.hello);
            return Flight::from_progress(
                self.original.identity.follow_initial(&hint, bytes),
                Some(self.original),
                self.previous_version,
            );
        }
        if let Some(hint) = self.version_hint {
            return self.negotiated(hint, bytes);
        }
        (None, false)
    }
    fn negotiated(self, hint: VersionNegotiationHint, bytes: &[u8]) -> (Option<Flight>, bool) {
        if let Some((identity, progress)) = self
            .original
            .identity
            .follow_negotiated_initial(hint, bytes)
        {
            let original = RepeatRetryOriginal {
                identity,
                token: None,
            };
            return Flight::retryable(progress, original, Some(Box::new(self.original.identity)));
        }
        (Some(Flight::Retryable(self)), false)
    }
    fn sent_original(mut self, bytes: &[u8]) -> (Option<Flight>, bool) {
        let repeat = match self.hello.take() {
            Some(hello) if self.hint.is_none() => {
                let Some(progress) = hello.observe(bytes) else {
                    return (None, false);
                };
                let (hello, repeat) = progress_parts(progress);
                self.hello = hello;
                repeat
            }
            hello => {
                self.hello = hello;
                false
            }
        };
        (Some(Flight::Retryable(self)), repeat)
    }

    fn observe_hint(&mut self, bytes: &[u8]) -> bool {
        if version_negotiation_envelope(bytes) {
            if self.original.token.is_none()
                && self.hint.is_none()
                && self.previous_version.is_none()
            {
                self.original
                    .identity
                    .observe_version_negotiation(bytes, &mut self.version_hint);
            }
            return true;
        }
        self.original.identity.observe_retry(bytes, &mut self.hint)
    }
}

fn progress_parts(progress: RepeatProgress) -> (Option<Box<RepeatInitial>>, bool) {
    match progress {
        RepeatProgress::Complete { repeat } => (None, repeat),
        RepeatProgress::Incomplete { hello, repeat } => (Some(hello), repeat),
    }
}
