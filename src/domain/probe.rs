//! Values shared by probe execution and publication policy.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Observation {
    pub delay: u16,
    /// Kept for groups sharing a target but accepting different HTTP responses.
    pub status: Option<u16>,
    pub satisfied: bool,
}

impl Observation {
    pub const FAILED: Self = Self {
        delay: 0,
        status: None,
        satisfied: false,
    };

    pub fn automatic_sample(self) -> Option<u16> {
        (self.satisfied && self.delay != 0).then_some(self.delay)
    }
}

/// Validated inclusive status ranges. An empty list accepts every response.
#[derive(Debug, Clone, Copy)]
pub struct StatusPolicy<'a> {
    ranges: &'a [(u16, u16)],
}

impl<'a> StatusPolicy<'a> {
    pub fn new(ranges: &'a [(u16, u16)]) -> Self {
        Self { ranges }
    }

    pub fn is_unrestricted(self) -> bool {
        self.ranges.is_empty()
    }

    pub fn accepts(self, status: u16) -> bool {
        self.is_unrestricted()
            || self
                .ranges
                .iter()
                .any(|(start, end)| (*start..=*end).contains(&status))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_ranges_are_inclusive_and_empty_means_any_response() {
        assert!(StatusPolicy::new(&[]).accepts(500));
        let policy = StatusPolicy::new(&[(200, 204), (301, 301)]);
        for status in [200, 204, 301] {
            assert!(policy.accepts(status));
        }
        for status in [199, 205, 300, 302] {
            assert!(!policy.accepts(status));
        }
        assert!(!policy.is_unrestricted());
    }

    #[test]
    fn only_satisfied_nonzero_delays_are_automatic_samples() {
        let sample = |delay, satisfied| {
            Observation {
                delay,
                satisfied,
                status: Some(200),
            }
            .automatic_sample()
        };
        assert_eq!(sample(5, true), Some(5));
        assert_eq!(sample(5, false), None);
        assert_eq!(sample(0, true), None);
        assert_eq!(Observation::FAILED.automatic_sample(), None);
    }
}
