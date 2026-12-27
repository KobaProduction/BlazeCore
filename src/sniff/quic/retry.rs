use super::*;
use aws_lc_rs::aead::{AES_128_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::digest::{SHA256, digest};
type RepeatOrigin = (RetryOriginal, Option<[u8; 32]>);
type RetryKeyAndNonce = ([u8; 16], [u8; 12]);

impl RetryOriginal {
    pub(super) fn from_initial(initial: &Initial<'_>) -> Self {
        Self {
            destination_id: initial.destination_id.into(),
            source_id: initial.source_id.into(),
            version: initial.version,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_cold_initial(datagram: &[u8]) -> Option<Self> {
        let (initial, _) = Initial::for_repeat(datagram)?;
        (initial.token.is_empty() && initial.destination_id.len() >= 8)
            .then(|| Self::from_initial(&initial))
    }

    pub(crate) fn matches_cold_initial(&self, datagram: &[u8]) -> bool {
        Initial::for_repeat(datagram).is_some_and(|(initial, _)| {
            initial.token.is_empty() && self.matches_cold_identity(&initial)
        })
    }

    pub(crate) fn from_repeat_initial(datagram: &[u8]) -> Option<RepeatOrigin> {
        let (initial, _) = Initial::for_repeat(datagram)?;
        (initial.destination_id.len() >= 8).then(|| {
            (
                Self::from_initial(&initial),
                token_fingerprint(initial.token),
            )
        })
    }

    pub(crate) fn matches_repeat_initial(&self, datagram: &[u8], token: Option<&[u8; 32]>) -> bool {
        Initial::for_repeat(datagram).is_some_and(|(initial, _)| {
            self.matches_cold_identity(&initial)
                && token == token_fingerprint(initial.token).as_ref()
        })
    }

    #[cfg(test)]
    pub(crate) fn test_stale_token_retry_exchange() -> retry_tests::RetryExchange {
        retry_tests::stale_token_retry_exchange()
    }

    pub(crate) fn matches_reorder_cold_initial(&self, datagram: &[u8]) -> bool {
        self.reorder_cold_initial(datagram).is_some()
    }

    pub(crate) fn reorder_cold_packet_number(&self, datagram: &[u8]) -> Option<u64> {
        self.reorder_cold_initial(datagram)?
            .decrypt_numbered(|number, _| Some(number))
    }

    fn reorder_cold_initial<'a>(&self, datagram: &'a [u8]) -> Option<Initial<'a>> {
        let (initial, _) = Initial::for_repeat(datagram)?;
        self.matches_cold_identity(&initial).then_some(initial)
    }

    fn matches_cold_identity(&self, initial: &Initial<'_>) -> bool {
        initial.destination_id == self.destination_id.as_ref()
            && initial.source_id == self.source_id.as_ref()
            && same_version(initial.version, self.version)
    }

    pub(super) fn follow_hint(&self, datagram: &[u8]) -> Option<RetryHint> {
        let retry = RetryPacket::parse(datagram)?;
        (retry.destination_id == self.source_id.as_ref()
            && retry.source_id != self.destination_id.as_ref()
            && same_version(retry.version, self.version)
            && retry.valid_integrity_tag(&self.destination_id))
        .then(|| RetryHint {
            destination_id: retry.source_id.into(),
            token: retry.token.into(),
        })
    }

    pub(crate) fn observe_retry(&self, datagram: &[u8], hint: &mut Option<RetryHint>) -> bool {
        if RetryPacket::wire_version(datagram).is_none() {
            return false;
        }
        if hint.is_none() {
            *hint = self.follow_hint(datagram);
        }
        true
    }

    pub(crate) fn follow_initial(
        &self,
        hint: &RetryHint,
        datagram: &[u8],
    ) -> Option<RepeatProgress> {
        let (initial, standalone) = Initial::for_repeat(datagram)?;
        if !self.matches_retry_initial(hint, &initial) {
            return None;
        }
        RepeatInitial::from_initial(initial, standalone)
    }

    pub(crate) fn follow_reorder_initial(
        &self,
        hint: &RetryHint,
        floor: u64,
        datagram: &[u8],
    ) -> Option<InitialReorderFlight> {
        let initial = standalone_initial(datagram)?;
        if !self.matches_retry_initial(hint, &initial) {
            return None;
        }
        let pair = InitialReorderFlight::read_prefix(&initial, |number| number > floor)?;
        (pair.crypto.len() < pair.size).then_some(pair)
    }

    pub(super) fn matches_retry_initial(&self, hint: &RetryHint, initial: &Initial<'_>) -> bool {
        initial.destination_id == hint.destination_id.as_ref()
            && initial.source_id == self.source_id.as_ref()
            && initial.token == hint.token.as_ref()
            && same_version(initial.version, self.version)
    }

    fn version_negotiation_hint(&self, datagram: &[u8]) -> Option<VersionNegotiationHint> {
        if !version_negotiation_envelope(datagram) || datagram.len() > MAX_INITIAL_BYTES {
            return None;
        }
        let (destination_id, rest) = connection_id(&datagram[5..])?;
        let (source_id, versions) = connection_id(rest)?;
        if destination_id != self.source_id.as_ref()
            || source_id != self.destination_id.as_ref()
            || versions.is_empty()
            || !versions.len().is_multiple_of(4)
        {
            return None;
        }
        self.alternate(versions)
    }
    fn alternate(&self, versions: &[u8]) -> Option<VersionNegotiationHint> {
        let (original, alternate, version) = match self.version {
            Version::V1 => (QUIC_V1_WIRE, QUIC_V2_WIRE, Version::V2),
            Version::V2 => (QUIC_V2_WIRE, QUIC_V1_WIRE, Version::V1),
            _ => return None,
        };
        let mut advertised = false;
        for &encoded in versions.as_chunks::<4>().0 {
            let version = u32::from_be_bytes(encoded);
            if version == original {
                return None;
            }
            advertised |= version == alternate;
        }
        advertised.then_some(VersionNegotiationHint(version))
    }

    pub(crate) fn observe_version_negotiation(
        &self,
        datagram: &[u8],
        hint: &mut Option<VersionNegotiationHint>,
    ) {
        if hint.is_none() {
            *hint = self.version_negotiation_hint(datagram);
        }
    }

    pub(crate) fn follow_negotiated_initial(
        &self,
        hint: VersionNegotiationHint,
        datagram: &[u8],
    ) -> Option<(Self, RepeatProgress)> {
        let (initial, standalone) = Initial::for_repeat(datagram)?;
        if !initial.token.is_empty()
            || !same_version(initial.version, hint.0)
            || initial.destination_id.len() < 8
            || initial.destination_id == self.destination_id.as_ref()
        {
            return None;
        }
        let destination_id = initial.destination_id;
        let source_id = initial.source_id;
        let progress = RepeatInitial::from_initial(initial, standalone)?;
        Some((
            Self {
                destination_id: destination_id.into(),
                source_id: source_id.into(),
                version: hint.0,
            },
            progress,
        ))
    }
}

fn token_fingerprint(token: &[u8]) -> Option<[u8; 32]> {
    (!token.is_empty()).then(|| {
        digest(&SHA256, token)
            .as_ref()
            .try_into()
            .expect("SHA-256 length")
    })
}

impl<'a> RetryPacket<'a> {
    fn wire_version(datagram: &[u8]) -> Option<Version> {
        let &[first, a, b, c, d] = datagram.get(..5)? else {
            return None;
        };
        match (u32::from_be_bytes([a, b, c, d]), first & 0xf0) {
            (QUIC_V1_WIRE, 0xf0) => Some(Version::V1),
            (QUIC_V2_WIRE, 0xc0) => Some(Version::V2),
            _ => None,
        }
    }

    pub(super) fn parse(datagram: &'a [u8]) -> Option<Self> {
        if datagram.len() > MAX_INITIAL_BYTES {
            return None;
        }
        let version = Self::wire_version(datagram)?;
        let (body, tag) = datagram.split_at(datagram.len().checked_sub(RETRY_INTEGRITY_TAG_BYTES)?);
        let (destination_id, rest) = connection_id(body.get(5..)?)?;
        let (source_id, token) = connection_id(rest)?;
        (!token.is_empty()).then_some(Self {
            destination_id,
            source_id,
            token,
            version,
            body,
            tag: tag.try_into().ok()?,
        })
    }

    fn parameters(&self) -> Option<RetryKeyAndNonce> {
        // RFC 9001 §5.8 and RFC 9369 §3.3.3 use public key/nonce pairs.
        // A valid tag binds this Retry to the original DCID; it does not authenticate the peer.
        Some(match self.version {
            Version::V1 => (
                0xbe0c_690b_9f66_575a_1d76_6b54_e368_c84e_u128.to_be_bytes(),
                [
                    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
                ],
            ),
            Version::V2 => (
                0x8fb4_b01b_56ac_48e2_60fb_cbce_ad7c_cc92_u128.to_be_bytes(),
                [
                    0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a,
                ],
            ),
            _ => return None,
        })
    }
    fn associated_data(&self, original_destination_id: &[u8]) -> Option<Vec<u8>> {
        let id_len = u8::try_from(original_destination_id.len()).ok()?;
        let mut associated_data =
            Vec::with_capacity(1 + original_destination_id.len() + self.body.len());
        associated_data.push(id_len);
        associated_data.extend_from_slice(original_destination_id);
        associated_data.extend_from_slice(self.body);
        Some(associated_data)
    }
    fn valid_integrity_tag(&self, original_destination_id: &[u8]) -> bool {
        let Some((key_bytes, nonce)) = self.parameters() else {
            return false;
        };
        let Ok(key) = UnboundKey::new(&AES_128_GCM, &key_bytes) else {
            return false;
        };
        let Some(associated_data) = self.associated_data(original_destination_id) else {
            return false;
        };
        // Retry uses empty plaintext and the tag is the entire AEAD input.
        let mut tag = self.tag;
        LessSafeKey::new(key)
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(associated_data.as_slice()),
                &mut tag,
            )
            .is_ok()
    }
}
