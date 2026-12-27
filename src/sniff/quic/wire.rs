use super::*;
impl<'a> Initial<'a> {
    pub(in crate::sniff) fn parse(datagram: &'a [u8]) -> Option<Self> {
        // A client Initial datagram is at least 1200 bytes (RFC 9000 §14.1).
        if datagram.len() < MIN_INITIAL_DATAGRAM_BYTES {
            return None;
        }
        Self::parse_packet(datagram)
    }

    pub(super) fn parse_packet(datagram: &'a [u8]) -> Option<Self> {
        let version = Self::version(datagram)?;
        let (destination_id, rest) = connection_id(&datagram[5..])?;
        let (source_id, mut rest) = connection_id(rest)?;
        let token_len = length(&mut rest)?;
        let (token, mut rest) = rest.split_at_checked(token_len)?;
        let payload_len = length(&mut rest)?;
        if !(20..=rest.len()).contains(&payload_len) {
            return None;
        }
        let number_offset = datagram.len() - rest.len();
        Some(Self {
            packet: &datagram[..number_offset + payload_len],
            destination_id,
            source_id,
            token,
            version,
            number_offset,
        })
    }
    fn version(datagram: &[u8]) -> Option<Version> {
        let &[first, a, b, c, d] = datagram.get(..5)? else {
            return None;
        };
        Some(match (u32::from_be_bytes([a, b, c, d]), first & 0xf0) {
            (QUIC_V1_WIRE, 0xc0) => Version::V1,
            (QUIC_V2_WIRE, 0xd0) => Version::V2,
            _ => return None,
        })
    }
    pub(super) fn for_repeat(datagram: &'a [u8]) -> Option<(Self, bool)> {
        if datagram.len() > MAX_INITIAL_BYTES {
            return None;
        }
        let initial = Self::parse(datagram)?;
        let mut tail = &datagram[initial.packet.len()..];
        let standalone = tail.is_empty();
        // RFC 9000 §12.2. Only the leading Initial is decrypted. Each opaque
        // long packet consumes its header and at least 20 protected bytes.
        while !tail.is_empty() {
            tail = initial.after_coalesced_packet(tail)?;
        }
        Some((initial, standalone))
    }

    fn matches_type(&self, bytes: &[u8]) -> Option<()> {
        let &[first, a, b, c, d] = bytes.get(..5)? else {
            return None;
        };
        let header = (u32::from_be_bytes([a, b, c, d]), first & 0xf0);
        let matching_type = match self.version {
            Version::V1 => matches!(header, (QUIC_V1_WIRE, 0xd0 | 0xe0)),
            Version::V2 => matches!(header, (QUIC_V2_WIRE, 0xe0 | 0xf0)),
            _ => false,
        };
        if !matching_type {
            return None;
        }
        Some(())
    }
    fn after_coalesced_packet<'b>(&self, bytes: &'b [u8]) -> Option<&'b [u8]> {
        self.matches_type(bytes)?;
        let (destination_id, rest) = connection_id(&bytes[5..])?;
        let (source_id, mut rest) = connection_id(rest)?;
        if destination_id != self.destination_id || source_id != self.source_id {
            return None;
        }
        let payload_len = length(&mut rest)?;
        // Header protection needs a 16-byte sample after a 4-byte PN offset.
        if payload_len < 20 {
            return None;
        }
        rest.get(payload_len..)
    }

    pub(in crate::sniff) fn inspect(self) -> Inspection {
        let mut crypto = CryptoBytes::default();
        match self.feed(&mut crypto) {
            Some(Progress::Finished(hostname)) => Inspection::Complete(hostname),
            Some(Progress::Pending) if !crypto.data.is_empty() => {
                Inspection::Incomplete(PendingInitial {
                    destination_id: self.destination_id.into(),
                    version: self.version,
                    crypto,
                })
            }
            _ => Inspection::Complete(None),
        }
    }

    pub(super) fn feed(&self, crypto: &mut CryptoBytes) -> Option<Progress> {
        self.decrypt(|frames| inspect_frames(crypto, frames))
    }

    pub(super) fn decrypt<T>(&self, inspect: impl FnOnce(&[u8]) -> Option<T>) -> Option<T> {
        self.decrypt_from_peer(self.destination_id, rustls::Side::Server, inspect)
    }

    pub(super) fn decrypt_from_peer<T>(
        &self,
        epoch_destination_id: &[u8],
        local_side: rustls::Side,
        inspect: impl FnOnce(&[u8]) -> Option<T>,
    ) -> Option<T> {
        self.decrypt_numbered_from_peer(epoch_destination_id, local_side, |_, frames| {
            inspect(frames)
        })
    }

    pub(super) fn decrypt_numbered<T>(
        &self,
        inspect: impl FnOnce(u64, &[u8]) -> Option<T>,
    ) -> Option<T> {
        self.decrypt_numbered_from_peer(self.destination_id, rustls::Side::Server, inspect)
    }

    fn decrypt_numbered_from_peer<T>(
        &self,
        epoch_destination_id: &[u8],
        local_side: rustls::Side,
        inspect: impl FnOnce(u64, &[u8]) -> Option<T>,
    ) -> Option<T> {
        if self.packet.len() > MAX_INITIAL_BYTES {
            return None;
        }
        let mut wire = self.packet.to_vec();
        let suite = rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
            .tls13()?
            .quic_suite()?;
        let keys = suite.keys(epoch_destination_id, local_side, self.version);
        let (number, number_len) = self.number(&mut wire, &keys.remote)?;
        let (header, encrypted) = wire.split_at_mut(self.number_offset + number_len);
        let frames = keys
            .remote
            .packet
            .decrypt_in_place(number, header, encrypted)
            .ok()?;
        inspect(number, frames)
    }
    fn number(
        &self,
        wire: &mut [u8],
        remote: &rustls::quic::DirectionalKeys,
    ) -> Option<(u64, usize)> {
        let (header, rest) = wire.split_at_mut(self.number_offset);
        let (number, sample) = rest.split_at_mut(4);
        let sample = sample.get(..remote.header.sample_len())?;
        remote
            .header
            .decrypt_in_place(sample, &mut header[0], number)
            .ok()?;
        if header[0] & 0x0c != 0 {
            return None;
        }
        let number_len = usize::from(header[0] & 3) + 1;
        // The initial flight uses the low packet-number space. Later epochs are not inspected.
        let number = number[..number_len]
            .iter()
            .fold(0u64, |value, &byte| (value << 8) | u64::from(byte));
        Some((number, number_len))
    }
}
