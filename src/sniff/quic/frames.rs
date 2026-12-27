use super::*;
pub(super) fn read_frame<'a>(frames: &mut &'a [u8], strict: bool) -> Option<Frame<'a>> {
    let before = frames.len();
    let kind = varint(frames)?;
    // The supported frame types all use a one-byte encoding.
    if strict && before - frames.len() != 1 {
        return None;
    }
    match kind {
        0 => Some(Frame::Padding),
        1 => Some(Frame::Ping),
        2 | 3 => {
            if strict {
                validate_ack(frames, kind == 3)?;
            } else {
                skip_ack(frames, kind == 3)?;
            }
            Some(Frame::Ack)
        }
        6 => crypto_frame(frames),
        _ => None,
    }
}
fn crypto_frame<'a>(frames: &mut &'a [u8]) -> Option<Frame<'a>> {
    let offset = length(frames)?;
    let len = length(frames)?;
    let (chunk, rest) = frames.split_at_checked(len)?;
    *frames = rest;
    Some(Frame::Crypto(offset, chunk))
}
pub(super) fn validate_server_initial_frames(
    mut frames: &[u8],
    allow_ack_eliciting: bool,
) -> Option<()> {
    let mut meaningful = false;
    while !frames.is_empty() {
        match read_frame(&mut frames, true)? {
            Frame::Padding => {}
            Frame::Ack => meaningful = true,
            Frame::Ping if allow_ack_eliciting => meaningful = true,
            Frame::Crypto(offset, data) if allow_ack_eliciting => {
                let end = u64::try_from(offset.checked_add(data.len())?).ok()?;
                quinn::VarInt::try_from(end).ok()?;
                meaningful = true;
            }
            _ => return None,
        }
    }
    meaningful.then_some(())
}

pub(super) fn inspect_frames(crypto: &mut CryptoBytes, mut frames: &[u8]) -> Option<Progress> {
    while !frames.is_empty() {
        if let Frame::Crypto(offset, chunk) = read_frame(&mut frames, false)? {
            crypto.insert(offset, chunk)?;
            if let Progress::Finished(hostname) = crypto.progress() {
                return Some(Progress::Finished(hostname));
            }
        }
    }
    Some(Progress::Pending)
}

pub(super) fn repeat_frames(crypto: &mut CryptoBytes, mut frames: &[u8]) -> Option<HelloProgress> {
    let mut added = false;
    while !frames.is_empty() {
        if let Frame::Crypto(offset, chunk) = read_frame(&mut frames, true)? {
            added |= crypto.insert(offset, chunk)?;
        }
    }
    repeat_progress(crypto, added)
}
fn repeat_progress(crypto: &CryptoBytes, added: bool) -> Option<HelloProgress> {
    let handshake = crypto.handshake();
    if crypto.data.is_empty() || handshake.first().is_some_and(|&kind| kind != 1) {
        return None;
    }
    if handshake.len() < TLS_HANDSHAKE_HEADER {
        // Keep bounded ranges from Initial packets that passed packet protection
        // checks. Copy only after the flight has a complete ClientHello header.
        return Some(HelloProgress::Incomplete { repeat: false });
    }
    let size = client_hello_size(handshake)?;
    if crypto.data.len() > size {
        return None;
    }
    if let Some(message) = handshake.get(..size) {
        accept_client_hello(message)?;
        return Some(HelloProgress::Complete);
    }
    Some(HelloProgress::Incomplete { repeat: added })
}

fn skip_ack(frames: &mut &[u8], ecn: bool) -> Option<()> {
    // Largest acknowledged, delay, range count, first range, then pairs.
    length(frames)?;
    length(frames)?;
    let range_count = length(frames)?;
    length(frames)?;
    let count = range_count
        .checked_mul(2)?
        .checked_add(if ecn { 3 } else { 0 })?;
    if count > frames.len() {
        return None;
    }
    for _ in 0..count {
        length(frames)?;
    }
    Some(())
}

fn validate_ack(frames: &mut &[u8], ecn: bool) -> Option<()> {
    let largest = varint(frames)?;
    varint(frames)?; // ACK delay
    let count = length(frames)?;
    let mut smallest = largest.checked_sub(varint(frames)?)?;
    for _ in 0..count {
        let gap = varint(frames)?;
        let range = varint(frames)?;
        smallest = smallest.checked_sub(gap + 2)?.checked_sub(range)?;
    }
    for _ in 0..usize::from(ecn) * 3 {
        varint(frames)?;
    }
    Some(())
}

const CRYPTO_WORD_BITS: usize = u64::BITS as usize;

fn crypto_bit(index: usize) -> (usize, u64) {
    (index / CRYPTO_WORD_BITS, 1 << (index % CRYPTO_WORD_BITS))
}

fn crypto_occupied(words: &[u64], index: usize) -> bool {
    let (word, bit) = crypto_bit(index);
    words.get(word).is_some_and(|&value| value & bit != 0)
}

impl CryptoBytes {
    pub(super) fn insert(&mut self, offset: usize, chunk: &[u8]) -> Option<bool> {
        let end = offset.checked_add(chunk.len())?;
        if end > MAX_CLIENT_HELLO_BYTES {
            return None;
        }
        if chunk.is_empty() {
            return Some(false);
        }
        self.check_overlap(offset, end, chunk)?;
        if end <= self.contiguous {
            return Some(false);
        }
        let start = offset.max(self.contiguous);
        let chunk = &chunk[start - offset..];
        if self.occupied.is_none() && start == self.contiguous {
            self.data.extend_from_slice(chunk);
            self.contiguous = end;
            return Some(true);
        }
        self.insert_sparse(start, end, chunk)
    }
    fn check_overlap(&self, offset: usize, end: usize, chunk: &[u8]) -> Option<()> {
        let overlap_end = end.min(self.contiguous);
        if offset < overlap_end && self.data[offset..overlap_end] != chunk[..overlap_end - offset] {
            return None;
        }
        Some(())
    }
    fn insert_sparse(&mut self, start: usize, end: usize, chunk: &[u8]) -> Option<bool> {
        self.check_sparse(start, end, chunk)?;
        if end > self.data.len() {
            self.data.resize(end, 0);
        }
        let occupied = Self::coverage(&mut self.occupied, end);
        let extended = Self::fill(&mut self.data, occupied, start..end, chunk);
        self.contiguous += (self.contiguous..self.data.len())
            .take_while(|&index| crypto_occupied(occupied, index))
            .count();
        if self.contiguous == self.data.len() {
            self.occupied = None;
        }
        Some(extended)
    }
    fn fill(
        data: &mut [u8],
        occupied: &mut [u64],
        range: std::ops::Range<usize>,
        chunk: &[u8],
    ) -> bool {
        let mut extended = false;
        for (index, &byte) in range.zip(chunk) {
            let (word, bit) = crypto_bit(index);
            let word = &mut occupied[word];
            if *word & bit == 0 {
                *word |= bit;
                data[index] = byte;
                extended = true;
            }
        }
        extended
    }
    fn check_sparse(&self, start: usize, end: usize, chunk: &[u8]) -> Option<()> {
        // Check existing sparse overlaps before growing or updating the assembly.
        let previous = self.occupied.as_deref().unwrap_or_default();
        for (index, &byte) in (start..end).zip(chunk) {
            if crypto_occupied(previous, index) && self.data[index] != byte {
                return None;
            }
        }
        Some(())
    }
    fn coverage(storage: &mut Option<Box<[u64]>>, end: usize) -> &mut [u64] {
        let words = end.div_ceil(CRYPTO_WORD_BITS).next_power_of_two();
        let occupied = storage.get_or_insert_with(|| vec![0; words].into_boxed_slice());
        if occupied.len() < words {
            let mut grown = vec![0; words].into_boxed_slice();
            grown[..occupied.len()].copy_from_slice(occupied);
            *occupied = grown;
        }
        occupied
    }
    pub(super) fn handshake(&self) -> &[u8] {
        &self.data[..self.contiguous]
    }

    fn progress(&self) -> Progress {
        let handshake = self.handshake();
        if handshake.len() < TLS_HANDSHAKE_HEADER {
            return Progress::Pending;
        }
        let Some(size) = client_hello_size(handshake) else {
            return Progress::Finished(None);
        };
        match handshake.get(..size) {
            Some(message) => Progress::Finished(read_hostname(message)),
            None => Progress::Pending,
        }
    }
}
