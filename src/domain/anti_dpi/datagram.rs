use core::num::{NonZeroU8, NonZeroU16, NonZeroU32};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramStrategy {
    QuicInitialRepeat(QuicRepeatBudget),
    QuicInitialReorder(QuicReorderBudget),
    DiscordDiscoveryRepeat(OneShotRepeatBudget),
    DtlsClientHelloRepeat(DtlsRepeatBudget),
    StunBindingRepeat(OneShotRepeatBudget),
    UdpInitialRepeat(QuicRepeatBudget),
    WireguardInitiationRepeat(OneShotRepeatBudget),
}

impl DatagramStrategy {
    pub fn quic_repeat_budget(self) -> Option<QuicRepeatBudget> {
        match self {
            Self::QuicInitialRepeat(budget) | Self::UdpInitialRepeat(budget) => Some(budget),
            Self::DiscordDiscoveryRepeat(_)
            | Self::DtlsClientHelloRepeat(_)
            | Self::StunBindingRepeat(_)
            | Self::WireguardInitiationRepeat(_)
            | Self::QuicInitialReorder(_) => None,
        }
    }

    /// Copy budget for repeat strategies. Reordering has no copy budget and does not use this value.
    pub fn repeat_copies(self) -> RepeatCopies {
        match self {
            Self::QuicInitialRepeat(budget) | Self::UdpInitialRepeat(budget) => budget.copies,
            Self::DtlsClientHelloRepeat(budget) => budget.one_shot().copies,
            Self::DiscordDiscoveryRepeat(budget)
            | Self::StunBindingRepeat(budget)
            | Self::WireguardInitiationRepeat(budget) => budget.copies,
            Self::QuicInitialReorder(_) => RepeatCopies::One,
        }
    }

    pub fn repeat_delay(self) -> Option<RepeatDelay> {
        match self {
            Self::QuicInitialRepeat(budget) | Self::UdpInitialRepeat(budget) => {
                budget.repeat_delay()
            }
            Self::DtlsClientHelloRepeat(budget) => budget.one_shot().repeat_delay(),
            Self::DiscordDiscoveryRepeat(budget)
            | Self::StunBindingRepeat(budget)
            | Self::WireguardInitiationRepeat(budget) => budget.repeat_delay(),
            Self::QuicInitialReorder(_) => None,
        }
    }

    pub fn repeat_hop_limit(self) -> Option<NonZeroU8> {
        self.quic_repeat_budget()
            .and_then(QuicRepeatBudget::repeat_hop_limit)
            .or_else(|| {
                self.one_shot_budget()
                    .and_then(OneShotRepeatBudget::repeat_hop_limit)
            })
    }

    pub fn one_shot_budget(self) -> Option<OneShotRepeatBudget> {
        match self {
            Self::DtlsClientHelloRepeat(budget) => Some(budget.one_shot()),
            Self::DiscordDiscoveryRepeat(budget)
            | Self::StunBindingRepeat(budget)
            | Self::WireguardInitiationRepeat(budget) => Some(budget),
            Self::QuicInitialRepeat(_)
            | Self::UdpInitialRepeat(_)
            | Self::QuicInitialReorder(_) => None,
        }
    }
}

/// Limits on holding the original datagrams of a QUIC Initial flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicReorderBudget {
    hold_ms: u8,
    max_initial_datagrams: u8,
    initial_order: Option<[u8; QuicReorderBudget::MAX_INITIAL_DATAGRAMS as usize]>,
    inter_send_delay_ms: Option<NonZeroU8>,
}

impl QuicReorderBudget {
    pub const MIN_HOLD_MS: u8 = 1;
    pub const MAX_HOLD_MS: u8 = 100;
    pub const DEFAULT_HOLD_MS: u8 = 20;
    pub const MIN_INITIAL_DATAGRAMS: u8 = 2;
    pub const MAX_INITIAL_DATAGRAMS: u8 = 4;
    pub const DEFAULT_INITIAL_DATAGRAMS: u8 = 2;
    pub const MIN_INTER_SEND_DELAY_MS: u8 = 1;
    pub const MAX_INTER_SEND_DELAY_MS: u8 = 50;

    pub fn new(hold_ms: u8) -> Option<Self> {
        (Self::MIN_HOLD_MS..=Self::MAX_HOLD_MS)
            .contains(&hold_ms)
            .then_some(Self {
                hold_ms,
                ..Self::default()
            })
    }

    pub fn with_max_initial_datagrams(self, max_initial_datagrams: u8) -> Option<Self> {
        let valid_count = (Self::MIN_INITIAL_DATAGRAMS..=Self::MAX_INITIAL_DATAGRAMS)
            .contains(&max_initial_datagrams);
        let valid_order =
            self.initial_order.is_none() || self.max_initial_datagrams == max_initial_datagrams;
        (valid_count && valid_order).then_some(Self {
            max_initial_datagrams,
            ..self
        })
    }

    pub fn with_initial_order(self, positions: &[u8]) -> Option<Self> {
        let count = self.max_initial_datagrams;
        if positions.len() != usize::from(count)
            || !(1..=count).all(|position| positions.contains(&position))
        {
            return None;
        }
        let mut order = [0; Self::MAX_INITIAL_DATAGRAMS as usize];
        order[..positions.len()].copy_from_slice(positions);
        Some(Self {
            initial_order: Some(order),
            ..self
        })
    }

    pub fn initial_order(&self) -> Option<&[u8]> {
        self.initial_order
            .as_ref()
            .map(|order| &order[..usize::from(self.max_initial_datagrams)])
    }

    pub fn with_inter_send_delay_ms(self, delay_ms: u8) -> Option<Self> {
        let delay = NonZeroU8::new(delay_ms)
            .filter(|delay| delay.get() <= Self::MAX_INTER_SEND_DELAY_MS)?;
        Some(Self {
            inter_send_delay_ms: Some(delay),
            ..self
        })
    }

    pub fn inter_send_delay_ms(self) -> Option<u8> {
        self.inter_send_delay_ms.map(NonZeroU8::get)
    }

    pub const fn hold_ms(self) -> u8 {
        self.hold_ms
    }

    pub const fn max_initial_datagrams(self) -> u8 {
        self.max_initial_datagrams
    }
}

impl Default for QuicReorderBudget {
    fn default() -> Self {
        Self {
            hold_ms: Self::DEFAULT_HOLD_MS,
            max_initial_datagrams: Self::DEFAULT_INITIAL_DATAGRAMS,
            initial_order: None,
            inter_send_delay_ms: None,
        }
    }
}

/// Copy count and optional pacing for an eligible first datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OneShotRepeatBudget {
    copies: RepeatCopies,
    delay: Option<RepeatDelay>,
    window_ms: Option<NonZeroU16>,
    payload_limit: Option<RepeatPayloadLimit>,
    hop_limit: Option<NonZeroU8>,
}

impl OneShotRepeatBudget {
    pub fn new(copies: RepeatCopies) -> Self {
        Self {
            copies,
            delay: None,
            window_ms: None,
            payload_limit: None,
            hop_limit: None,
        }
    }

    pub fn with_repeat_delay(mut self, delay: RepeatDelay) -> Self {
        self.delay = Some(delay);
        self
    }

    pub fn repeat_delay(self) -> Option<RepeatDelay> {
        self.delay
    }

    pub fn with_repeat_hop_limit(mut self, hop_limit: NonZeroU8) -> Self {
        self.hop_limit = Some(hop_limit);
        self
    }

    pub fn repeat_hop_limit(self) -> Option<NonZeroU8> {
        self.hop_limit
    }

    pub fn with_repeat_window_ms(mut self, ms: u16) -> Option<Self> {
        self.window_ms = Some(repeat_window_limit(ms)?);
        Some(self)
    }

    pub fn repeat_window_ms(self) -> Option<u16> {
        self.window_ms.map(NonZeroU16::get)
    }

    pub fn effective_window_ms(self) -> Option<u16> {
        self.repeat_window_ms()
            .or_else(|| self.delay.map(|_| QuicRepeatBudget::MAX_REPEAT_WINDOW_MS))
    }

    pub fn with_max_repeat_payload_bytes(mut self, limit: RepeatPayloadLimit) -> Self {
        self.payload_limit = Some(limit);
        self
    }

    pub fn max_repeat_payload_bytes(self) -> Option<RepeatPayloadLimit> {
        self.payload_limit
    }
}

impl From<RepeatCopies> for OneShotRepeatBudget {
    fn from(copies: RepeatCopies) -> Self {
        Self::new(copies)
    }
}

/// Copy limits for the first DTLS ClientHello and its optional response to HelloVerifyRequest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtlsRepeatBudget {
    repeat: OneShotRepeatBudget,
    max_initial_datagrams: u8,
    repeat_after_cookie: bool,
}

impl DtlsRepeatBudget {
    pub const MIN_INITIAL_DATAGRAMS: u8 = 1;
    pub const MAX_INITIAL_DATAGRAMS: u8 = 4;
    pub const DEFAULT_INITIAL_DATAGRAMS: u8 = 1;
    pub const DEFAULT_FLIGHT_WINDOW_MS: u16 = QuicRepeatBudget::MAX_REPEAT_WINDOW_MS;

    pub fn new(repeat: OneShotRepeatBudget, max_initial_datagrams: u8) -> Option<Self> {
        (Self::MIN_INITIAL_DATAGRAMS..=Self::MAX_INITIAL_DATAGRAMS)
            .contains(&max_initial_datagrams)
            .then_some(Self {
                repeat,
                max_initial_datagrams,
                repeat_after_cookie: false,
            })
    }

    pub fn single(repeat: OneShotRepeatBudget) -> Self {
        Self {
            repeat,
            max_initial_datagrams: Self::DEFAULT_INITIAL_DATAGRAMS,
            repeat_after_cookie: false,
        }
    }

    pub fn one_shot(self) -> OneShotRepeatBudget {
        self.repeat
    }

    pub fn max_initial_datagrams(self) -> u8 {
        self.max_initial_datagrams
    }

    pub fn with_repeat_after_cookie(mut self, enabled: bool) -> Self {
        self.repeat_after_cookie = enabled;
        self
    }

    pub fn repeat_after_cookie(self) -> bool {
        self.repeat_after_cookie
    }

    pub fn tracks_flight(self) -> bool {
        self.repeat_after_cookie || self.max_initial_datagrams > Self::DEFAULT_INITIAL_DATAGRAMS
    }

    pub fn effective_window_ms(self) -> Option<u16> {
        self.repeat.effective_window_ms().or_else(|| {
            self.tracks_flight()
                .then_some(Self::DEFAULT_FLIGHT_WINDOW_MS)
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum RepeatCopies {
    #[default]
    One = 1,
    Two = 2,
}

impl RepeatCopies {
    pub const MIN: u8 = Self::One as u8;
    pub const MAX: u8 = Self::Two as u8;

    pub fn new(copies: u8) -> Option<Self> {
        match copies {
            Self::MIN => Some(Self::One),
            Self::MAX => Some(Self::Two),
            _ => None,
        }
    }

    pub fn get(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicRepeatBudget {
    max_initial_datagrams: u8,
    repeat_window_ms: u16,
    copies: RepeatCopies,
    repeat_delay: Option<RepeatDelay>,
    max_repeat_payload_bytes: Option<RepeatPayloadLimit>,
    repeat_hop_limit: Option<NonZeroU8>,
}

impl QuicRepeatBudget {
    pub const MIN_INITIAL_DATAGRAMS: u8 = 1;
    pub const MAX_INITIAL_DATAGRAMS: u8 = 4;
    pub const MIN_REPEAT_WINDOW_MS: u16 = 1;
    pub const MAX_REPEAT_WINDOW_MS: u16 = 300;

    pub fn new(max_initial_datagrams: u8, repeat_window_ms: u16) -> Option<Self> {
        let repeat_window_ms = repeat_window_limit(repeat_window_ms)?.get();
        (Self::MIN_INITIAL_DATAGRAMS..=Self::MAX_INITIAL_DATAGRAMS)
            .contains(&max_initial_datagrams)
            .then_some(Self {
                max_initial_datagrams,
                repeat_window_ms,
                copies: RepeatCopies::default(),
                repeat_delay: None,
                max_repeat_payload_bytes: None,
                repeat_hop_limit: None,
            })
    }

    pub fn with_copies(mut self, copies: RepeatCopies) -> Self {
        self.copies = copies;
        self
    }

    pub fn with_repeat_delay(mut self, delay: RepeatDelay) -> Self {
        self.repeat_delay = Some(delay);
        self
    }

    pub fn repeat_delay(self) -> Option<RepeatDelay> {
        self.repeat_delay
    }

    pub fn with_repeat_hop_limit(mut self, hop_limit: NonZeroU8) -> Self {
        self.repeat_hop_limit = Some(hop_limit);
        self
    }

    pub fn repeat_hop_limit(self) -> Option<NonZeroU8> {
        self.repeat_hop_limit
    }

    pub fn with_max_repeat_payload_bytes(mut self, limit: RepeatPayloadLimit) -> Self {
        self.max_repeat_payload_bytes = Some(limit);
        self
    }

    pub fn max_repeat_payload_bytes(self) -> Option<RepeatPayloadLimit> {
        self.max_repeat_payload_bytes
    }

    pub fn max_initial_datagrams(self) -> u8 {
        self.max_initial_datagrams
    }

    pub fn repeat_window_ms(self) -> u16 {
        self.repeat_window_ms
    }
}

fn repeat_window_limit(ms: u16) -> Option<NonZeroU16> {
    NonZeroU16::new(ms).filter(|ms| ms.get() <= QuicRepeatBudget::MAX_REPEAT_WINDOW_MS)
}

impl Default for QuicRepeatBudget {
    fn default() -> Self {
        Self {
            max_initial_datagrams: Self::MAX_INITIAL_DATAGRAMS,
            repeat_window_ms: Self::MAX_REPEAT_WINDOW_MS,
            copies: RepeatCopies::default(),
            repeat_delay: None,
            max_repeat_payload_bytes: None,
            repeat_hop_limit: None,
        }
    }
}

/// Minimum delay between an original or optional repeat and the next copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepeatDelay(NonZeroU8);

impl RepeatDelay {
    pub const MIN_MS: u8 = NonZeroU8::MIN.get();
    pub const MAX_MS: u8 = 100;

    pub fn from_millis(ms: u8) -> Option<Self> {
        NonZeroU8::new(ms)
            .filter(|ms| ms.get() <= Self::MAX_MS)
            .map(Self)
    }

    pub const fn as_millis(self) -> u8 {
        self.0.get()
    }
}

/// Byte budget for optional copies accepted by the socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepeatPayloadLimit(NonZeroU32);

impl RepeatPayloadLimit {
    pub const MIN_BYTES: u32 = NonZeroU32::MIN.get();
    // At most four 4096-byte Initial datagrams can be copied twice.
    pub const MAX_BYTES: u32 = 32 * 1024;

    pub fn from_bytes(bytes: u32) -> Option<Self> {
        NonZeroU32::new(bytes)
            .filter(|bytes| bytes.get() <= Self::MAX_BYTES)
            .map(Self)
    }

    pub const fn as_bytes(self) -> u32 {
        self.0.get()
    }
}
