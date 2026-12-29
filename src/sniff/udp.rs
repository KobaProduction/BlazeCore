pub(crate) use super::quic::{
    InitialReorderFlight, PendingInitial, Progress, RepeatInitial, RepeatProgress, RetryHint,
    RetryOriginal, VersionNegotiationHint, version_negotiation_envelope,
};
use super::quic::{Inspection, QuicVersion};
use crate::rules::Protocol;

#[path = "udp/dtls_flight.rs"]
mod dtls_flight;
pub(crate) use dtls_flight::{
    DtlsClientHelloFlight, DtlsClientHelloProgress, DtlsClientHelloStart, DtlsCookieChallenge,
    DtlsCookieCheck, DtlsHelloVerify, DtlsIdentity, dtls_cold_records,
};

type PendingAuthority = (Box<PendingInitial>, QuicVersion, bool);

pub(crate) struct Hint {
    pub protocol: Protocol,
    pub hostname: Option<String>,
    pub pending_initial: Option<Box<PendingInitial>>,
    pub(crate) auto_initial: Option<AutoInitial>,
}

#[derive(Clone, Copy)]
pub(crate) enum AutoAuthority {
    Literal,
    Named,
}

pub(crate) enum AutoInitial {
    Literal(QuicVersion, Box<[u8]>),
    Named(QuicVersion, Box<[u8]>),
    VerifiedName(QuicVersion, String),
}

impl Hint {
    pub(crate) fn start_auto_authority(&mut self) -> Option<PendingAuthority> {
        let Some(AutoInitial::Named(version, packet)) = self
            .auto_initial
            .take_if(|initial| matches!(initial, AutoInitial::Named(..)))
        else {
            return None;
        };
        // Existing sniff evidence came from this same datagram.
        if let Some(pending) = self.pending_initial.take() {
            return Some((pending, version, true));
        }
        if let Some(hostname) = &self.hostname {
            self.auto_initial = Some(AutoInitial::VerifiedName(version, hostname.clone()));
            return None;
        }
        self.inspect_named(version, &packet)
    }
    fn inspect_named(&mut self, version: QuicVersion, packet: &[u8]) -> Option<PendingAuthority> {
        match super::quic::Initial::parse(packet)?.inspect() {
            Inspection::Complete(hostname) => {
                self.auto_initial =
                    hostname.map(|hostname| AutoInitial::VerifiedName(version, hostname));
                None
            }
            Inspection::Incomplete(pending) => Some((Box::new(pending), version, false)),
        }
    }

    pub(crate) fn auto_initial_verified(
        &mut self,
        authority: &crate::address::NetLocation,
        expected_version: QuicVersion,
    ) -> bool {
        if let Some(expected) = authority.address().hostname() {
            // Framed UDP ingress retains a single initial datagram. The shared
            // association startup handles subsequent fragments where available.
            let _ = self.start_auto_authority();
            return matches!(&self.auto_initial, Some(AutoInitial::VerifiedName(version, actual))
                if *version == expected_version && crate::rules::domain::normalize(actual).is_ok_and(|actual| actual == expected));
        }
        matches!(&self.auto_initial, Some(AutoInitial::Literal(version, packet))
            if *version == expected_version && super::quic::RepeatInitial::start(packet).is_some())
    }
}

#[derive(Clone, Copy)]
pub(crate) enum QuicRetention {
    Datagram,
    Flight,
}
impl From<bool> for QuicRetention {
    fn from(retain: bool) -> Self {
        if retain { Self::Flight } else { Self::Datagram }
    }
}
pub(crate) fn inspect(
    packet: &[u8],
    hostname_hint: bool,
    retention: QuicRetention,
) -> Option<Hint> {
    let protocol = if stun_layout(packet, |_, _, _| {}).is_some() {
        Protocol::Stun
    } else if dtls(packet) {
        Protocol::Dtls
    } else if discord_ip_discovery_request(packet) {
        Protocol::Discord
    } else if let Some(initial) = super::quic::Initial::parse(packet) {
        let mut hint = Hint::new(Protocol::Quic);
        if hostname_hint {
            hint.inspect_initial(initial, retention);
        }
        return Some(hint);
    } else if wireguard_control(packet) {
        Protocol::Wireguard
    } else if super::bittorrent::utp_syn(packet) {
        Protocol::Utp
    } else {
        return None;
    };
    Some(Hint::new(protocol))
}
impl Hint {
    fn new(protocol: Protocol) -> Self {
        Self {
            protocol,
            hostname: None,
            pending_initial: None,
            auto_initial: None,
        }
    }
    fn inspect_initial(&mut self, initial: super::quic::Initial<'_>, retention: QuicRetention) {
        match initial.inspect() {
            Inspection::Complete(observed) => self.hostname = observed,
            Inspection::Incomplete(partial) if matches!(retention, QuicRetention::Flight) => {
                self.pending_initial = Some(Box::new(partial))
            }
            Inspection::Incomplete(_) => {}
        }
    }
}

pub(crate) fn inspect_for_route(
    packet: &[u8],
    hostname_hint: bool,
    retention: QuicRetention,
    auto_authority: Option<AutoAuthority>,
) -> Option<Hint> {
    let mut hint = inspect(packet, hostname_hint, retention)?;
    if let Some(authority) = auto_authority
        && hint.protocol == Protocol::Quic
    {
        hint.auto_initial =
            super::quic::retain_initial(packet).map(|(version, packet)| match authority {
                AutoAuthority::Literal => AutoInitial::Literal(version, packet),
                AutoAuthority::Named => AutoInitial::Named(version, packet),
            });
    }
    Some(hint)
}

#[cfg(test)]
pub(crate) fn classify(packet: &[u8]) -> Option<Protocol> {
    inspect(packet, false, QuicRetention::Datagram).map(|hint| hint.protocol)
}

pub(crate) fn wireguard_initiation(packet: &[u8]) -> bool {
    packet.len() == 148 && packet.starts_with(&[1, 0, 0, 0])
}

pub(crate) fn wireguard_control(packet: &[u8]) -> bool {
    // WireGuard v1 handshake initiation, response and cookie reply use a
    // type octet, three reserved zero octets and a fixed message length.
    wireguard_initiation(packet)
        || matches!(
            (packet.get(..4), packet.len()),
            (Some([2, 0, 0, 0]), 92) | (Some([3, 0, 0, 0]), 64)
        )
}

pub(crate) fn discord_ip_discovery_request(packet: &[u8]) -> bool {
    // The request has a big-endian type of 1, a 70-byte body and an empty address.
    // SSRC and port are unconstrained.
    packet.len() == 74 && packet[..4] == [0, 1, 0, 70] && packet[8..72] == [0; 64]
}

pub(crate) fn quic_initial_envelope(packet: &[u8]) -> bool {
    super::quic::Initial::parse(packet).is_some()
}

const MAX_STUN_REPEAT_BYTES: usize = 1200;

pub(crate) fn stun_binding_request(packet: &[u8]) -> bool {
    is_stun_binding_candidate(packet) && stun_repeat_eligibility(packet) == Some(true)
}

fn is_stun_binding_candidate(packet: &[u8]) -> bool {
    packet.len() <= MAX_STUN_REPEAT_BYTES && packet.starts_with(&[0x00, 0x01])
}

/// A framed STUN message and whether it is an eligible Binding Request.
pub(crate) fn stun_repeat_eligibility(packet: &[u8]) -> Option<bool> {
    let mut eligible = is_stun_binding_candidate(packet);
    stun_layout(packet, |kind, len, last| {
        eligible = eligible && repeatable_stun_attribute(kind, len, last);
    })?;
    Some(eligible)
}

fn repeatable_stun_attribute(kind: u16, len: usize, last: bool) -> bool {
    // Unknown, nomination, and response-altering attributes are ineligible.
    // The STUN peer still validates MESSAGE-INTEGRITY and FINGERPRINT values.
    match kind {
        0x0006 => len < 509,         // USERNAME
        0x0008 => len == 20,         // MESSAGE-INTEGRITY
        0x001c => len == 32,         // MESSAGE-INTEGRITY-SHA256 (full length)
        0x0024 => len == 4,          // PRIORITY
        0x8022 => len <= 508,        // SOFTWARE (maximum UTF-8 length for 127 characters)
        0x8028 => len == 4 && last,  // FINGERPRINT
        0x8029 | 0x802a => len == 8, // ICE-CONTROLLED / ICE-CONTROLLING
        _ => false,
    }
}

fn stun_layout(packet: &[u8], mut attribute: impl FnMut(u16, usize, bool)) -> Option<()> {
    stun_header(packet)?;
    // RFC 8489 attribute lengths exclude padding, whose contents are unconstrained.
    let mut attributes = &packet[20..];
    while !attributes.is_empty() {
        if attributes.len() < 4 {
            return None;
        }
        let kind = u16::from_be_bytes([attributes[0], attributes[1]]);
        let len = u16::from_be_bytes([attributes[2], attributes[3]]) as usize;
        let padded = (len + 3) & !3;
        let rest = attributes.get(4 + padded..)?;
        attribute(kind, len, rest.is_empty());
        attributes = rest;
    }
    Some(())
}
fn stun_header(packet: &[u8]) -> Option<()> {
    if packet.len() < 20 || packet[0] & 0xc0 != 0 || packet[4..8] != [0x21, 0x12, 0xa4, 0x42] {
        return None;
    }
    let len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if !len.is_multiple_of(4) || len + 20 != packet.len() {
        return None;
    }
    Some(())
}
const DTLS_RECORD_HEADER_LEN: usize = 13;
const DTLS_HANDSHAKE_HEADER_LEN: usize = 12;
const MAX_DTLS_REPEAT_BYTES: usize = 4096;

fn dtls(mut packet: &[u8]) -> bool {
    if packet.is_empty() {
        return false;
    }
    // Classic records may be concatenated. CID and unified headers require session state.
    while !packet.is_empty() {
        let Some((_, _, rest)) = dtls_record(packet) else {
            return false;
        };
        packet = rest;
    }
    true
}

type DtlsRecord<'a> = (&'a [u8; DTLS_RECORD_HEADER_LEN], &'a [u8], &'a [u8]);
type DtlsVector<'a> = (&'a [u8], &'a [u8]);

fn dtls_record(packet: &[u8]) -> Option<DtlsRecord<'_>> {
    let (header, bytes) = packet.split_first_chunk::<DTLS_RECORD_HEADER_LEN>()?;
    if !matches!(header[0], 20..=24 | 26) || !dtls_legacy_version(&header[1..3]) {
        return None;
    }
    let length = usize::from(u16::from_be_bytes([header[11], header[12]]));
    let (fragment, rest) = bytes.split_at_checked(length)?;
    Some((header, fragment, rest))
}

fn dtls_legacy_version(version: &[u8]) -> bool {
    matches!(version, [0xfe, 0xff | 0xfd])
}

/// A classic DTLS datagram and whether it is one complete initial ClientHello.
pub(crate) fn dtls_repeat_eligibility(packet: &[u8]) -> Option<bool> {
    let (header, fragment, rest) = dtls_record(packet)?;
    if !rest.is_empty() {
        return dtls(rest).then_some(false);
    }
    Some(
        packet.len() <= MAX_DTLS_REPEAT_BYTES
            && header[0] == 22
            && header[3..11] == [0; 8]
            && dtls_initial_client_hello(fragment),
    )
}

fn dtls_initial_client_hello(fragment: &[u8]) -> bool {
    let Some((header, body)) = fragment.split_first_chunk::<DTLS_HANDSHAKE_HEADER_LEN>() else {
        return false;
    };
    let length = u32::from_be_bytes([0, header[1], header[2], header[3]]) as usize;
    header[0] == 1
        && header[4..9] == [0; 5]
        && header[1..4] == header[9..12]
        && body.len() == length
        && dtls_client_hello_body(body).is_some()
}

fn dtls_client_hello_body(body: &[u8]) -> Option<()> {
    dtls_client_hello_fields(body)?
        .cookie
        .is_empty()
        .then_some(())
}

struct DtlsClientHelloFields<'a> {
    before_cookie: &'a [u8],
    cookie: &'a [u8],
    after_cookie: &'a [u8],
}

fn dtls_client_hello_fields(body: &[u8]) -> Option<DtlsClientHelloFields<'_>> {
    let (version_and_random, vectors) = body.split_at_checked(34)?;
    let (session_id, vectors) = dtls_byte_vector(vectors)?;
    let before_cookie = &body[..body.len() - vectors.len()];
    let (cookie, after_cookie) = dtls_byte_vector(vectors)?;
    let (ciphers, vectors) = dtls_short_vector(after_cookie)?;
    let (compression, extensions) = dtls_byte_vector(vectors)?;
    if !dtls_legacy_version(&version_and_random[..2])
        || session_id.len() > 32
        || ciphers.is_empty()
        || !ciphers.len().is_multiple_of(2)
        || compression.is_empty()
    {
        return None;
    }
    validate_extensions(extensions)?;
    Some(DtlsClientHelloFields {
        before_cookie,
        cookie,
        after_cookie: &after_cookie[..after_cookie.len() - extensions.len()],
    })
}
fn validate_extensions(extensions: &[u8]) -> Option<()> {
    if !extensions.is_empty() {
        let (_, rest) = dtls_short_vector(extensions)?;
        if !rest.is_empty() {
            return None;
        }
    }
    Some(())
}
fn dtls_byte_vector(bytes: &[u8]) -> Option<DtlsVector<'_>> {
    let (length, rest) = bytes.split_first()?;
    rest.split_at_checked(usize::from(*length))
}

fn dtls_short_vector(bytes: &[u8]) -> Option<DtlsVector<'_>> {
    let (length, rest) = bytes.split_first_chunk::<2>()?;
    rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))
}

#[cfg(test)]
pub(crate) mod tests;
