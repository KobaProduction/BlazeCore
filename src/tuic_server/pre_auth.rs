use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Buf, Bytes};
use futures::future::{BoxFuture, FutureExt};
use futures::stream::{FuturesUnordered, StreamExt};
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio_util::sync::CancellationToken;

use crate::async_stream::{AsyncPing, AsyncStream};
use crate::config::GlobalLimits;
use crate::inbound_access::AccessSession;
use crate::quic_stream::QuicStream;
use crate::resources::{Budget, BudgetPermit, ResourceScope};

use super::{COMMAND_TYPE_AUTHENTICATE, COMMAND_TYPE_DISSOCIATE, COMMAND_TYPE_PACKET};

const MAX_PACKET_LEN: usize = super::MAX_HEADER_LEN + 65535;

#[derive(Clone, Copy)]
pub(super) struct Settings {
    pub uni_streams: usize,
    bi_streams: usize,
    bytes: usize,
}

impl Settings {
    pub fn new(limits: GlobalLimits) -> Self {
        Self {
            uni_streams: limits
                .max_streams_per_connection
                .unwrap_or(super::UNI_STREAM_WINDOW as usize)
                .min(super::UNI_STREAM_WINDOW as usize),
            bi_streams: limits.max_streams_per_connection.unwrap_or(4096),
            bytes: limits.quic_receive_window.max(MAX_PACKET_LEN),
        }
    }
}

struct ChargedBytes {
    bytes: Vec<u8>,
    filled: usize,
    _local: BudgetPermit,
    _global: BudgetPermit,
}

impl AsRef<[u8]> for ChargedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..self.filled]
    }
}

fn allocate(
    size: usize,
    budget: &Arc<Budget>,
    resources: &Arc<ResourceScope>,
) -> Option<ChargedBytes> {
    let local = budget.acquire(size)?;
    let global = resources.try_quic_memory(size)?;
    Some(ChargedBytes {
        bytes: vec![0; size],
        filled: size,
        _local: local,
        _global: global,
    })
}

pub(super) enum UniCommand {
    Authenticate([u8; 48]),
    Data(Bytes),
}

pub(super) type UniReader = BoxFuture<'static, io::Result<Option<UniCommand>>>;
pub(super) type BiReader = BoxFuture<'static, io::Result<Option<BufferedBi>>>;

pub(super) struct Pending {
    pub uni: Vec<UniReader>,
    pub bi: Vec<BiReader>,
}

#[derive(Default)]
struct Readers {
    authenticating: bool,
    #[cfg(test)]
    polls: usize,
    #[cfg(test)]
    accepted: usize,
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

// Only the length prefix is inspected here; semantic packet validation stays in the dispatcher.
fn command_len(prefix: &[u8]) -> io::Result<Option<usize>> {
    if prefix.len() < 2 {
        return Ok(None);
    }
    if prefix[0] != 5 {
        return Err(invalid("invalid TUIC version"));
    }
    Ok(match prefix[1] {
        COMMAND_TYPE_AUTHENTICATE => Some(50),
        COMMAND_TYPE_DISSOCIATE => Some(4),
        COMMAND_TYPE_PACKET => return packet_length(prefix),
        _ => return Err(invalid("invalid TUIC uni command")),
    })
}

fn packet_length(prefix: &[u8]) -> io::Result<Option<usize>> {
    if prefix.len() < 11 {
        return Ok(None);
    }
    let address_len = match prefix[10] {
        0x00 => {
            let Some(&len) = prefix.get(11) else {
                return Ok(None);
            };
            1 + 1 + len as usize + 2
        }
        0x01 => 7,
        0x02 => 19,
        0xff => 1,
        _ => return Err(invalid("invalid TUIC address type")),
    };
    Ok(Some(
        10 + address_len + u16::from_be_bytes([prefix[8], prefix[9]]) as usize,
    ))
}
pub(super) async fn read_uni_stream(stream: quinn::RecvStream) -> io::Result<Option<UniCommand>> {
    read_uni(stream, None).await
}

#[derive(Clone)]
struct Staging {
    budget: Arc<Budget>,
    readers: Arc<Mutex<Readers>>,
    resources: Arc<ResourceScope>,
}
async fn read_uni(
    mut stream: quinn::RecvStream,
    staging: Option<Staging>,
) -> io::Result<Option<UniCommand>> {
    let mut prefix = [0; 12];
    AsyncReadExt::read_exact(&mut stream, &mut prefix[..2]).await?;
    command_len(&prefix[..2])?;
    if prefix[1] == COMMAND_TYPE_AUTHENTICATE {
        return read_credentials(stream, staging.as_ref()).await;
    }
    let (total, filled) = read_prefix(&mut stream, &mut prefix).await?;
    read_data(stream, staging, &prefix[..filled], total).await
}

async fn read_credentials(
    mut stream: quinn::RecvStream,
    staging: Option<&Staging>,
) -> io::Result<Option<UniCommand>> {
    if let Some(staging) = staging {
        let mut readers = staging.readers.lock();
        if readers.authenticating {
            return Err(invalid("duplicate TUIC authentication"));
        }
        readers.authenticating = true;
    }
    let mut credentials = [0; 48];
    AsyncReadExt::read_exact(&mut stream, &mut credentials).await?;
    Ok(Some(UniCommand::Authenticate(credentials)))
}
async fn read_prefix(
    stream: &mut quinn::RecvStream,
    prefix: &mut [u8; 12],
) -> io::Result<(usize, usize)> {
    let mut filled = 2;
    let total = loop {
        if let Some(total) = command_len(&prefix[..filled])? {
            break total;
        }
        let needed = if filled < 11 { 11 } else { 12 };
        AsyncReadExt::read_exact(stream, &mut prefix[filled..needed]).await?;
        filled = needed;
    };
    Ok((total, filled))
}
async fn read_data(
    mut stream: quinn::RecvStream,
    staging: Option<Staging>,
    prefix: &[u8],
    total: usize,
) -> io::Result<Option<UniCommand>> {
    let filled = prefix.len();
    let data = if let Some(staging) = staging {
        let Some(mut data) = allocate(total, &staging.budget, &staging.resources) else {
            log::debug!("Dropping pre-auth TUIC command: staging budget exhausted");
            return Ok(None);
        };
        data.bytes[..filled].copy_from_slice(prefix);
        AsyncReadExt::read_exact(&mut stream, &mut data.bytes[filled..]).await?;
        Bytes::from_owner(data)
    } else {
        let mut data = vec![0; total];
        data[..filled].copy_from_slice(prefix);
        AsyncReadExt::read_exact(&mut stream, &mut data[filled..]).await?;
        Bytes::from(data)
    };
    Ok(Some(UniCommand::Data(data)))
}

struct ResetOnDrop(Option<quinn::SendStream>);

impl Drop for ResetOnDrop {
    fn drop(&mut self) {
        if let Some(send) = &mut self.0 {
            let _ = send.reset(0u32.into());
        }
    }
}

mod buffered;
pub(super) use buffered::BufferedBi;
use buffered::read_bi;

pub(super) async fn authenticate(
    connection: &quinn::Connection,
    verify: impl FnOnce(&[u8; 48]) -> io::Result<Option<AccessSession>>,
    settings: Settings,
    resources: &Arc<ResourceScope>,
) -> io::Result<(Pending, Option<AccessSession>)> {
    let budget = Arc::new(Budget::new(Some(settings.bytes)));
    let staging = Staging {
        budget,
        readers: Arc::default(),
        resources: resources.clone(),
    };
    collect(connection, verify, settings, staging).await
}

async fn collect(
    connection: &quinn::Connection,
    verify: impl FnOnce(&[u8; 48]) -> io::Result<Option<AccessSession>>,
    settings: Settings,
    staging: Staging,
) -> io::Result<(Pending, Option<AccessSession>)> {
    let mut queue = Queue::default();
    loop {
        tokio::task::coop::consume_budget().await;
        let command = queue.next(connection, settings, &staging).await?;
        match command {
            Some(UniCommand::Authenticate(credentials)) => {
                let session = verify(&credentials)?;
                queue.authenticated.cancel();
                connection.set_max_concurrent_uni_streams((settings.uni_streams as u32).into());
                return Ok((queue.finish(), session));
            }
            Some(command) if queue.uni.len() < settings.uni_streams => queue.uni.push(command),
            _ => {}
        }
    }
}

#[derive(Default)]
struct Queue {
    uni_reads: FuturesUnordered<UniReader>,
    bi_reads: FuturesUnordered<BiReader>,
    uni: Vec<UniCommand>,
    bi: Vec<BufferedBi>,
    authenticated: CancellationToken,
}
impl Queue {
    async fn next(
        &mut self,
        connection: &quinn::Connection,
        settings: Settings,
        staging: &Staging,
    ) -> io::Result<Option<UniCommand>> {
        tokio::select! {
            biased;
            Some(result) = self.uni_reads.next(), if !self.uni_reads.is_empty() => return result,
            Some(result) = self.bi_reads.next(), if !self.bi_reads.is_empty() => self.bi.extend(result?),
            stream = connection.accept_uni(), if self.uni_reads.len() <= settings.uni_streams => {
                // A delayed AUTH still needs its own slot even when all other readers stall.
                self.uni_reads.push(staging.reader(stream?));
            }
            stream = connection.accept_bi(), if self.bi_reads.len() + self.bi.len() < settings.bi_streams => {
                let (send, recv) = stream?;
                let stream = BufferedBi::new(send, recv, connection.remote_address());
                self.bi_reads.push(read_bi(stream, staging.clone(), self.authenticated.clone()).boxed());
            }
        }
        Ok(None)
    }
    fn finish(self) -> Pending {
        let Self {
            uni,
            bi,
            uni_reads,
            bi_reads,
            ..
        } = self;
        let uni = uni
            .into_iter()
            .map(|command| futures::future::ready(Ok(Some(command))).boxed())
            .chain(uni_reads)
            .collect();
        let bi = bi
            .into_iter()
            .map(|stream| futures::future::ready(Ok(Some(stream))).boxed())
            .chain(bi_reads)
            .collect();
        Pending { uni, bi }
    }
}
impl Staging {
    fn reader(&self, stream: quinn::RecvStream) -> UniReader {
        let reader = read_uni(stream, Some(self.clone())).boxed();
        #[cfg(test)]
        let reader = {
            self.readers.lock().accepted += 1;
            let mut reader = reader;
            let counter = self.readers.clone();
            std::future::poll_fn(move |cx| {
                counter.lock().polls += 1;
                reader.as_mut().poll(cx)
            })
            .boxed()
        };
        reader
    }
}

#[cfg(test)]
mod tests;
