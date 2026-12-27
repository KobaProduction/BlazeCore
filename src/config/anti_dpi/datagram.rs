use super::*;
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QuicReorderConfig {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    hold_ms: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    max_initial_datagrams: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    initial_order: Option<Vec<u8>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    inter_send_delay_ms: Option<u8>,
}

impl QuicReorderConfig {
    pub(super) fn budget(&self) -> io::Result<QuicReorderBudget> {
        let mut budget = self.initial_budget()?;
        if let Some(order) = &self.initial_order {
            budget = budget.with_initial_order(order).ok_or_else(|| {
                crate::config::composition::invalid(
                    "initial_order must be a permutation of 1..=max_initial_datagrams",
                )
            })?;
        }
        if let Some(delay_ms) = self.inter_send_delay_ms {
            budget = budget.with_inter_send_delay_ms(delay_ms).ok_or_else(|| {
                crate::config::composition::invalid(format!(
                    "inter_send_delay_ms must be {}..={}",
                    QuicReorderBudget::MIN_INTER_SEND_DELAY_MS,
                    QuicReorderBudget::MAX_INTER_SEND_DELAY_MS,
                ))
            })?;
        }
        Ok(budget)
    }
    fn initial_budget(&self) -> io::Result<QuicReorderBudget> {
        let hold_ms = self.hold_ms.unwrap_or(QuicReorderBudget::DEFAULT_HOLD_MS);
        let mut budget = QuicReorderBudget::new(hold_ms).ok_or_else(|| {
            crate::config::composition::invalid(format!(
                "hold_ms must be {}..={}",
                QuicReorderBudget::MIN_HOLD_MS,
                QuicReorderBudget::MAX_HOLD_MS,
            ))
        })?;
        if let Some(max_initial_datagrams) = self.max_initial_datagrams {
            budget = budget
                .with_max_initial_datagrams(max_initial_datagrams)
                .ok_or_else(|| {
                    crate::config::composition::invalid(format!(
                        "max_initial_datagrams must be {}..={}",
                        QuicReorderBudget::MIN_INITIAL_DATAGRAMS,
                        QuicReorderBudget::MAX_INITIAL_DATAGRAMS,
                    ))
                })?;
        }
        Ok(budget)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QuicRepeatConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_initial_datagrams: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repeat_window_ms: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repeat_copies: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_delay_ms: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    max_repeat_payload_bytes: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_hop_limit: Option<NonZeroU8>,
}

impl QuicRepeatConfig {
    pub(super) fn budget(&self) -> io::Result<QuicRepeatBudget> {
        let defaults = QuicRepeatBudget::default();
        let copies = repeat_copies(self.repeat_copies)?;
        let mut budget = QuicRepeatBudget::new(
            self.max_initial_datagrams.unwrap_or(defaults.max_initial_datagrams()),
            self.repeat_window_ms.unwrap_or(defaults.repeat_window_ms()),
        ).map(|budget| budget.with_copies(copies)).ok_or_else(|| crate::config::composition::invalid(format!(
            "QUIC repeat requires max_initial_datagrams from 1 to {} and repeat_window_ms from 1 to {}",
            QuicRepeatBudget::MAX_INITIAL_DATAGRAMS,
            QuicRepeatBudget::MAX_REPEAT_WINDOW_MS,
        )))?;
        if let Some(delay) = repeat_delay(self.repeat_delay_ms)? {
            budget = budget.with_repeat_delay(delay);
        }
        if let Some(hop_limit) = repeat_hop_limit(self.repeat_hop_limit)? {
            budget = budget.with_repeat_hop_limit(hop_limit);
        }
        Ok(match repeat_payload_limit(self.max_repeat_payload_bytes)? {
            Some(limit) => budget.with_max_repeat_payload_bytes(limit),
            None => budget,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OneShotRepeatConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repeat_copies: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_delay_ms: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_window_ms: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    max_repeat_payload_bytes: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_hop_limit: Option<NonZeroU8>,
}

impl OneShotRepeatConfig {
    pub(super) fn budget(&self) -> io::Result<OneShotRepeatBudget> {
        let mut budget = OneShotRepeatBudget::new(repeat_copies(self.repeat_copies)?);
        if let Some(delay) = repeat_delay(self.repeat_delay_ms)? {
            budget = budget.with_repeat_delay(delay);
        }
        if let Some(hop_limit) = repeat_hop_limit(self.repeat_hop_limit)? {
            budget = budget.with_repeat_hop_limit(hop_limit);
        }
        if let Some(ms) = self.repeat_window_ms {
            budget = budget.with_repeat_window_ms(ms).ok_or_else(|| {
                crate::config::composition::invalid(format!(
                    "repeat_window_ms must be 1..={}",
                    QuicRepeatBudget::MAX_REPEAT_WINDOW_MS
                ))
            })?;
        }
        Ok(match repeat_payload_limit(self.max_repeat_payload_bytes)? {
            Some(limit) => budget.with_max_repeat_payload_bytes(limit),
            None => budget,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DtlsRepeatConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repeat_copies: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_delay_ms: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_window_ms: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    max_repeat_payload_bytes: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    max_initial_datagrams: Option<u8>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    repeat_after_cookie: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_hop_limit: Option<NonZeroU8>,
}

impl DtlsRepeatConfig {
    pub(super) fn budget(&self) -> io::Result<DtlsRepeatBudget> {
        let repeat = OneShotRepeatConfig {
            repeat_copies: self.repeat_copies,
            repeat_delay_ms: self.repeat_delay_ms,
            repeat_window_ms: self.repeat_window_ms,
            max_repeat_payload_bytes: self.max_repeat_payload_bytes,
            repeat_hop_limit: self.repeat_hop_limit,
        }
        .budget()?;
        let limit = self
            .max_initial_datagrams
            .unwrap_or(DtlsRepeatBudget::DEFAULT_INITIAL_DATAGRAMS);
        DtlsRepeatBudget::new(repeat, limit)
            .map(|budget| budget.with_repeat_after_cookie(self.repeat_after_cookie))
            .ok_or_else(|| {
                crate::config::composition::invalid(format!(
                    "max_initial_datagrams must be {}..={}",
                    DtlsRepeatBudget::MIN_INITIAL_DATAGRAMS,
                    DtlsRepeatBudget::MAX_INITIAL_DATAGRAMS,
                ))
            })
    }
}

fn repeat_hop_limit(limit: Option<NonZeroU8>) -> io::Result<Option<NonZeroU8>> {
    if limit.is_some() && !UDP_REPEAT_HOP_LIMIT_AVAILABLE {
        return Err(crate::config::composition::invalid(
            "repeat_hop_limit requires a Linux or Windows build",
        ));
    }
    Ok(limit)
}

fn repeat_payload_limit(bytes: Option<u32>) -> io::Result<Option<RepeatPayloadLimit>> {
    bytes
        .map(|bytes| {
            RepeatPayloadLimit::from_bytes(bytes).ok_or_else(|| {
                crate::config::composition::invalid(format!(
                    "max_repeat_payload_bytes must be 1..={}",
                    RepeatPayloadLimit::MAX_BYTES
                ))
            })
        })
        .transpose()
}

fn repeat_copies(copies: Option<u8>) -> io::Result<RepeatCopies> {
    copies.map_or(Ok(RepeatCopies::default()), |copies| {
        RepeatCopies::new(copies)
            .ok_or_else(|| crate::config::composition::invalid("repeat_copies must be 1 or 2"))
    })
}

fn repeat_delay(ms: Option<u8>) -> io::Result<Option<RepeatDelay>> {
    ms.map(|ms| {
        RepeatDelay::from_millis(ms).ok_or_else(|| {
            crate::config::composition::invalid(format!(
                "repeat_delay_ms must be 1..={}",
                RepeatDelay::MAX_MS
            ))
        })
    })
    .transpose()
}
