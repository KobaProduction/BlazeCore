use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use aws_lc_rs::aead::{
    Aad, Algorithm, BoundKey, NONCE_LEN, Nonce, NonceSequence, OpeningKey, SealingKey, UnboundKey,
};
use aws_lc_rs::error::Unspecified;
use futures::ready;
use parking_lot::Mutex;
use rand::Rng;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::aead_util::TAG_LEN;
use super::salt_checker::SaltChecker;
use super::shadowsocks_key::ShadowsocksKey;
use super::shadowsocks_stream_type::ShadowsocksStreamType;
use crate::async_stream::{
    AsyncFlushMessage, AsyncMessageStream, AsyncPing, AsyncReadMessage, AsyncShutdownMessage,
    AsyncStream, AsyncWriteMessage,
};
use crate::util::allocate_vec;

fn generate_iv(buf: &mut [u8]) {
    let mut rng = rand::rng();
    rng.fill_bytes(buf);
}

pub struct IncreasingSequence([u8; NONCE_LEN]);

impl IncreasingSequence {
    fn new() -> IncreasingSequence {
        IncreasingSequence([0u8; NONCE_LEN])
    }
}

impl NonceSequence for IncreasingSequence {
    fn advance(&mut self) -> Result<Nonce, Unspecified> {
        let ret = Nonce::assume_unique_for_key(self.0);
        for i in self.0.iter_mut() {
            *i = i.wrapping_add(1);
            if *i > 0 {
                break;
            }
        }
        Ok(ret)
    }
}

pub struct ShadowsocksStream {
    clock: Option<Arc<crate::clock::RuntimeClock>>,
    stream: Box<dyn AsyncStream>,

    stream_type: ShadowsocksStreamType,
    algorithm: &'static Algorithm,
    salt_len: usize,
    key: Arc<Box<dyn ShadowsocksKey>>,
    salt_checker: Option<Arc<Mutex<dyn SaltChecker>>>,
    encrypt_iv: Box<[u8]>,
    decrypt_iv: Option<Box<[u8]>>,

    sealing_key: SealingKey<IncreasingSequence>,
    opening_key: Option<OpeningKey<IncreasingSequence>>,

    rx: InputBuffers,
    tx: WriteCache,

    is_initial_read: bool,
    is_initial_write: bool,
    is_eof: bool,
}

enum DecryptState {
    NeedData,
    BufferFull,
    Success,
}

const METADATA_SIZE: usize = 2 + (2 * TAG_LEN);

#[cfg(test)]
mod flush_tests;
mod read;
#[cfg(test)]
mod replay_tests;
#[cfg(test)]
mod tests;
mod write;
#[derive(Default)]
struct InputBuffers {
    unprocessed_buf: Box<[u8]>,
    unprocessed_start_offset: usize,
    unprocessed_end_offset: usize,
    unprocessed_pending_len: Option<usize>,
    processed_buf: Box<[u8]>,
    processed_start_offset: usize,
    processed_end_offset: usize,
}
impl InputBuffers {
    fn new(max_payload_len: usize) -> Self {
        let max_packet_len = max_payload_len + METADATA_SIZE;
        // Be able to store a full packet.
        let unprocessed_buf = allocate_vec(max_packet_len).into_boxed_slice();
        // Be able to store a full payload.
        let processed_buf = allocate_vec(max_payload_len).into_boxed_slice();
        Self {
            unprocessed_buf,
            processed_buf,
            ..Self::default()
        }
    }
}
#[derive(Default)]
struct WriteCache {
    write_cache: Box<[u8]>,
    write_cache_start_offset: usize,
    write_cache_end_offset: usize,
}
impl WriteCache {
    fn new(max_packet_len: usize) -> Self {
        // Set the write cache to exactly the size of 1 full packet.
        let write_cache = allocate_vec(max_packet_len).into_boxed_slice();
        Self {
            write_cache,
            ..Self::default()
        }
    }
}
fn sealing(
    algorithm: &'static Algorithm,
    salt_len: usize,
    key: &dyn ShadowsocksKey,
) -> (Box<[u8]>, SealingKey<IncreasingSequence>) {
    let mut encrypt_iv = allocate_vec(salt_len).into_boxed_slice();
    generate_iv(&mut encrypt_iv);

    let session_key = key.create_session_key(&encrypt_iv);
    let unbound_key = UnboundKey::new(algorithm, &session_key).unwrap();
    let sealing_key = SealingKey::new(unbound_key, IncreasingSequence::new());
    (encrypt_iv, sealing_key)
}

impl ShadowsocksStream {
    pub fn new(
        stream: Box<dyn AsyncStream>,
        stream_type: ShadowsocksStreamType,
        algorithm: &'static Algorithm,
        salt_len: usize,
        key: Arc<Box<dyn ShadowsocksKey>>,
        salt_checker: Option<Arc<Mutex<dyn SaltChecker>>>,
    ) -> Self {
        let (encrypt_iv, sealing_key) = sealing(algorithm, salt_len, key.as_ref().as_ref());
        Self {
            clock: None,
            stream,

            algorithm,
            salt_len,
            key,
            salt_checker,
            encrypt_iv,
            decrypt_iv: None,
            sealing_key,
            opening_key: None,
            rx: InputBuffers::new(stream_type.max_payload_len()),
            tx: WriteCache::new(stream_type.max_payload_len() + METADATA_SIZE),
            stream_type,
            is_initial_read: true,
            is_initial_write: true,
            is_eof: false,
        }
    }

    pub(super) fn with_clock(mut self, clock: Option<Arc<crate::clock::RuntimeClock>>) -> Self {
        self.clock = clock;
        self
    }

    fn unix_seconds(&self) -> std::io::Result<u64> {
        if let Some(clock) = &self.clock {
            return clock.unix_seconds();
        }
        Ok(std::time::SystemTime::now()
            .duration_since(std::time::SystemTime::UNIX_EPOCH)
            .map_err(std::io::Error::other)?
            .as_secs())
    }
}

impl AsyncRead for ShadowsocksStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.poll_read_inner(cx, buf, true)
    }
}

impl AsyncReadMessage for ShadowsocksStream {
    fn poll_read_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.poll_read_inner(cx, buf, false)
    }
}

impl AsyncPing for ShadowsocksStream {
    fn supports_ping(&self) -> bool {
        self.stream.supports_ping()
    }

    fn poll_write_ping(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<bool>> {
        Pin::new(&mut self.stream).poll_write_ping(cx)
    }
}

impl AsyncFlushMessage for ShadowsocksStream {
    fn poll_flush_message(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_flush(cx)
    }
}

impl AsyncShutdownMessage for ShadowsocksStream {
    fn poll_shutdown_message(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.poll_shutdown(cx)
    }
}

impl AsyncStream for ShadowsocksStream {
    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.stream.local_addr()
    }
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.stream.peer_addr()
    }
    fn preferred_write_size(&self) -> Option<std::num::NonZeroUsize> {
        match self.stream_type {
            ShadowsocksStreamType::Aead => {
                std::num::NonZeroUsize::new(self.stream_type.max_payload_len())
            }
            ShadowsocksStreamType::AEAD2022Server | ShadowsocksStreamType::AEAD2022Client => None,
        }
    }
}
impl AsyncMessageStream for ShadowsocksStream {}

fn validate_timestamp(timestamp: u64, now: u64) -> std::io::Result<()> {
    if timestamp.abs_diff(now) > 30 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "timestamp outside the 30-second window",
        ));
    }
    Ok(())
}
