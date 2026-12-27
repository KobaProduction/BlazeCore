mod frames;
mod retry;
mod wire;
use frames::{inspect_frames, read_frame, repeat_frames, validate_server_initial_frames};
use quinn_proto::coding::Codec;
use rustls::quic::Version;

const MAX_INITIAL_BYTES: usize = 4096;
const MIN_INITIAL_DATAGRAM_BYTES: usize = 1200;
const MAX_SERVER_INITIAL_CHECKS: u8 = 4;
const MAX_CLIENT_HELLO_BYTES: usize = 4096;
const TLS_RECORD_HEADER: usize = 5;
const TLS_HANDSHAKE_HEADER: usize = 4;
const RETRY_INTEGRITY_TAG_BYTES: usize = 16;
const QUIC_V1_WIRE: u32 = 1;
const QUIC_V2_WIRE: u32 = quinn_proto::QUIC_VERSION_2;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum QuicVersion {
    #[default]
    V1,
    V2,
}

impl QuicVersion {
    pub(crate) const fn wire(self) -> u32 {
        match self {
            Self::V1 => QUIC_V1_WIRE,
            Self::V2 => QUIC_V2_WIRE,
        }
    }
}

type RetainedInitial = (QuicVersion, Box<[u8]>);

pub(super) fn retain_initial(datagram: &[u8]) -> Option<RetainedInitial> {
    let (initial, _) = Initial::for_repeat(datagram)?;
    let version = match initial.version {
        Version::V1 => QuicVersion::V1,
        Version::V2 => QuicVersion::V2,
        _ => return None,
    };
    Some((version, datagram.into()))
}

pub(crate) enum Progress {
    Pending,
    Finished(Option<String>),
}

pub(super) enum Inspection {
    Complete(Option<String>),
    Incomplete(PendingInitial),
}

pub(crate) struct PendingInitial {
    destination_id: Box<[u8]>,
    version: Version,
    crypto: CryptoBytes,
}

pub(crate) enum RepeatProgress {
    Incomplete {
        hello: Box<RepeatInitial>,
        repeat: bool,
    },
    Complete {
        repeat: bool,
    },
}

enum HelloProgress {
    Incomplete { repeat: bool },
    Complete,
}

pub(crate) struct RepeatInitial {
    // Keep the key-derivation CID even if the peer supplies a new wire DCID.
    destination_id: Box<[u8]>,
    server_source_id: Option<Box<[u8]>>,
    source_id: Box<[u8]>,
    token: Box<[u8]>,
    version: Version,
    server_checks_left: u8,
    crypto: CryptoBytes,
}

impl RepeatInitial {
    pub(crate) fn start(datagram: &[u8]) -> Option<RepeatProgress> {
        let (initial, standalone) = Initial::for_repeat(datagram)?;
        Self::from_initial(initial, standalone)
    }

    fn from_initial(initial: Initial<'_>, standalone: bool) -> Option<RepeatProgress> {
        let mut crypto = CryptoBytes::default();
        match initial.decrypt(|frames| repeat_frames(&mut crypto, frames))? {
            HelloProgress::Complete => Some(RepeatProgress::Complete { repeat: standalone }),
            HelloProgress::Incomplete { repeat } => Some(RepeatProgress::Incomplete {
                hello: Self::pending(initial, crypto),
                repeat: repeat && standalone,
            }),
        }
    }

    fn pending(initial: Initial<'_>, crypto: CryptoBytes) -> Box<Self> {
        Box::new(Self {
            destination_id: initial.destination_id.into(),
            server_source_id: None,
            source_id: initial.source_id.into(),
            token: initial.token.into(),
            version: initial.version,
            server_checks_left: MAX_SERVER_INITIAL_CHECKS,
            crypto,
        })
    }

    #[cfg(test)]
    pub(crate) fn test_partial(datagram: &[u8]) -> RepeatProgress {
        let initial = Initial::parse(datagram).unwrap();
        let record = super::tests::hello(&rustls::version::TLS13, true);
        let mut crypto = CryptoBytes::default();
        let repeat = crypto
            .insert(0, &record[TLS_RECORD_HEADER..TLS_RECORD_HEADER + 64])
            .unwrap();
        RepeatProgress::Incomplete {
            hello: Self::pending(initial, crypto),
            repeat,
        }
    }

    pub(crate) fn observe(mut self: Box<Self>, datagram: &[u8]) -> Option<RepeatProgress> {
        let (initial, standalone) = Initial::for_repeat(datagram)?;
        if (initial.destination_id != self.destination_id.as_ref()
            && self.server_source_id.as_deref() != Some(initial.destination_id))
            || initial.source_id != self.source_id.as_ref()
            || initial.token != self.token.as_ref()
            || !same_version(initial.version, self.version)
        {
            return None;
        }
        let progress =
            initial.decrypt_from_peer(&self.destination_id, rustls::Side::Server, |frames| {
                repeat_frames(&mut self.crypto, frames)
            })?;
        match progress {
            HelloProgress::Complete => Some(RepeatProgress::Complete { repeat: standalone }),
            HelloProgress::Incomplete { repeat } => Some(RepeatProgress::Incomplete {
                hello: self,
                repeat: repeat && standalone,
            }),
        }
    }

    pub(crate) fn observe_server_initial(&mut self, datagram: &[u8]) {
        let Some(initial) = self.server_initial(datagram) else {
            return;
        };
        self.server_checks_left -= 1;
        let allow_ack_eliciting = datagram.len() >= MIN_INITIAL_DATAGRAM_BYTES;
        let protected =
            initial.decrypt_from_peer(&self.destination_id, rustls::Side::Client, |frames| {
                validate_server_initial_frames(frames, allow_ack_eliciting)
            });
        if protected.is_some() {
            self.server_source_id = Some(initial.source_id.into());
        }
    }
    fn server_initial<'a>(&self, datagram: &'a [u8]) -> Option<Initial<'a>> {
        if self.server_source_id.is_some()
            || self.server_checks_left == 0
            || datagram.len() > MAX_INITIAL_BYTES
        {
            return None;
        }
        let initial = Initial::parse_packet(datagram)?;
        if initial.destination_id != self.source_id.as_ref()
            || !initial.token.is_empty()
            || !same_version(initial.version, self.version)
        {
            return None;
        }
        Some(initial)
    }
}

/// Connection identity of an eligible Initial observed on this outbound.
pub(crate) struct RetryOriginal {
    destination_id: Box<[u8]>,
    source_id: Box<[u8]>,
    version: Version,
}

/// A contiguous ClientHello prefix in a standalone Initial.
pub(crate) struct InitialReorderFlight {
    crypto: Vec<u8>,
    size: usize,
    last_packet_number: u64,
}

pub(crate) struct InitialReorderProgress {
    pub(crate) packet_number: u64,
    pub(crate) complete: bool,
}

impl InitialReorderFlight {
    #[cfg(test)]
    pub(crate) fn start(datagram: &[u8]) -> Option<Self> {
        Self::start_cold(datagram)?.0
    }

    pub(crate) fn start_cold(datagram: &[u8]) -> Option<(Option<Self>, RetryOriginal)> {
        let initial = standalone_initial(datagram)?;
        if initial.destination_id.len() < 8 {
            return None;
        }
        let prefix = Self::read_prefix(&initial, |number| number == 0)?;
        let pair = if prefix.crypto.len() < prefix.size {
            Some(prefix)
        } else {
            accept_client_hello(&prefix.crypto)?;
            None
        };
        Some((pair, RetryOriginal::from_initial(&initial)))
    }

    fn read_prefix(initial: &Initial<'_>, valid_number: impl FnOnce(u64) -> bool) -> Option<Self> {
        initial.decrypt_numbered(|number, frames| {
            if !valid_number(number) {
                return None;
            }
            let mut crypto = Vec::new();
            append_contiguous_crypto(&mut crypto, frames, MAX_CLIENT_HELLO_BYTES)?;
            let size = client_hello_size(&crypto)?;
            (crypto.len() <= size).then_some(Self {
                crypto,
                size,
                last_packet_number: number,
            })
        })
    }

    pub(crate) fn last_packet_number(&self) -> u64 {
        self.last_packet_number
    }

    /// `held_first` is the same datagram used to start this flight.
    /// A rejected candidate ends the flight and its assembly must be discarded.
    pub(crate) fn push(
        &mut self,
        held_first: &[u8],
        next: &[u8],
    ) -> Option<InitialReorderProgress> {
        // The existing held bytes contain the opaque token. No second copy is needed.
        let first = standalone_initial(held_first)?;
        let initial = standalone_initial(next)?;
        if !same_reorder_flight(&first, &initial) {
            return None;
        }
        initial.decrypt_numbered(|number, frames| self.push_frames(number, frames))
    }

    fn push_frames(&mut self, number: u64, frames: &[u8]) -> Option<InitialReorderProgress> {
        if number <= self.last_packet_number {
            return None;
        }
        append_contiguous_crypto(&mut self.crypto, frames, self.size)?;
        let complete = self.crypto.len() == self.size;
        if complete {
            accept_client_hello(&self.crypto)?;
        }
        self.last_packet_number = number;
        Some(InitialReorderProgress {
            packet_number: number,
            complete,
        })
    }
}

fn same_reorder_flight(first: &Initial<'_>, next: &Initial<'_>) -> bool {
    same_version(first.version, next.version)
        && first.destination_id == next.destination_id
        && first.source_id == next.source_id
        && first.token == next.token
}

fn standalone_initial(datagram: &[u8]) -> Option<Initial<'_>> {
    if datagram.len() > MAX_INITIAL_BYTES {
        return None;
    }
    let initial = Initial::parse(datagram)?;
    (initial.packet.len() == datagram.len()).then_some(initial)
}

fn append_contiguous_crypto(crypto: &mut Vec<u8>, mut frames: &[u8], limit: usize) -> Option<()> {
    let initial_length = crypto.len();
    while !frames.is_empty() {
        match read_frame(&mut frames, true)? {
            Frame::Padding => {}
            Frame::Crypto(offset, chunk)
                if offset == crypto.len() && chunk.len() <= limit - offset =>
            {
                let end = offset + chunk.len();
                if end > crypto.capacity() {
                    let capacity = end.next_power_of_two().min(limit);
                    crypto.reserve_exact(capacity - offset);
                }
                crypto.extend_from_slice(chunk);
            }
            _ => return None,
        }
    }
    (crypto.len() > initial_length).then_some(())
}

/// An unauthenticated offer correlated to the old Initial, pending a new client Initial.
#[derive(Clone, Copy)]
pub(crate) struct VersionNegotiationHint(Version);

pub(crate) fn version_negotiation_envelope(datagram: &[u8]) -> bool {
    matches!(datagram, [first, 0, 0, 0, 0, ..] if first & 0x80 != 0)
}

/// A checked Retry is only a hint until the QUIC client follows it.
pub(crate) struct RetryHint {
    destination_id: Box<[u8]>,
    token: Box<[u8]>,
}

struct RetryPacket<'a> {
    destination_id: &'a [u8],
    source_id: &'a [u8],
    token: &'a [u8],
    version: Version,
    body: &'a [u8],
    tag: [u8; RETRY_INTEGRITY_TAG_BYTES],
}

fn same_version(first: Version, second: Version) -> bool {
    std::mem::discriminant(&first) == std::mem::discriminant(&second)
}

impl PendingInitial {
    pub(crate) fn observe(&mut self, datagram: &[u8]) -> Progress {
        let Some(initial) = Initial::parse(datagram) else {
            return Progress::Pending;
        };
        if initial.destination_id != self.destination_id.as_ref()
            || std::mem::discriminant(&initial.version) != std::mem::discriminant(&self.version)
        {
            return Progress::Pending;
        }
        initial
            .feed(&mut self.crypto)
            .unwrap_or(Progress::Finished(None))
    }
}

pub(super) struct Initial<'a> {
    packet: &'a [u8],
    destination_id: &'a [u8],
    source_id: &'a [u8],
    token: &'a [u8],
    version: Version,
    number_offset: usize,
}

type ConnectionIdAndRest<'a> = (&'a [u8], &'a [u8]);

fn connection_id(bytes: &[u8]) -> Option<ConnectionIdAndRest<'_>> {
    let (&len, rest) = bytes.split_first()?;
    if len > 20 {
        return None;
    }
    rest.split_at_checked(usize::from(len))
}

fn length(bytes: &mut &[u8]) -> Option<usize> {
    varint(bytes)?.try_into().ok()
}

fn varint(bytes: &mut &[u8]) -> Option<u64> {
    Some(quinn::VarInt::decode(bytes).ok()?.into_inner())
}

enum Frame<'a> {
    Crypto(usize, &'a [u8]),
    Padding,
    Ping,
    Ack,
}

#[derive(Default)]
struct CryptoBytes {
    data: Vec<u8>,
    // The contiguous prefix needs no bitmap. Sparse bits cover byte
    // positions at or beyond that prefix until the remaining gaps close.
    occupied: Option<Box<[u64]>>,
    contiguous: usize,
}

fn client_hello_size(handshake: &[u8]) -> Option<usize> {
    let &[1, hi, mid, lo] = handshake.get(..TLS_HANDSHAKE_HEADER)? else {
        return None;
    };
    let size = u32::from_be_bytes([0, hi, mid, lo]) as usize + TLS_HANDSHAKE_HEADER;
    (size <= MAX_CLIENT_HELLO_BYTES).then_some(size)
}

fn read_hostname(handshake: &[u8]) -> Option<String> {
    super::visible_hostname(accept_client_hello(handshake)?.client_hello())
}

fn accept_client_hello(handshake: &[u8]) -> Option<rustls::server::Accepted> {
    // QUIC carries the same TLS handshake messages without the TLS record header.
    // Only the copy used by the passive parser receives a record wrapper.
    let size = u16::try_from(handshake.len()).ok()?.to_be_bytes();
    let mut record = Vec::with_capacity(TLS_RECORD_HEADER + handshake.len());
    record.extend_from_slice(&[0x16, 3, 3, size[0], size[1]]);
    record.extend_from_slice(handshake);
    let mut acceptor = rustls::server::Acceptor::default();
    acceptor.read_tls(&mut record.as_slice()).ok()?;
    acceptor.accept().ok()?
}

#[cfg(test)]
#[path = "quic/assembly_tests.rs"]
mod assembly_tests;

#[cfg(test)]
#[path = "quic/coalesced_initial_tests.rs"]
mod coalesced_initial_tests;

#[cfg(test)]
#[path = "quic/retry_tests.rs"]
mod retry_tests;

#[cfg(test)]
mod tests;
