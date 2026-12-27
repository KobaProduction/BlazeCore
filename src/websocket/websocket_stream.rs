use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use futures::ready;
use futures::task::{ArcWake, AtomicWaker, waker_ref};
use log::warn;
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::async_stream::{AsyncPing, AsyncStream};
use crate::config::WebsocketPingType;
use crate::util::allocate_vec;

/// RFC 6455 limits control frame payloads to 125 bytes.
const MAX_CONTROL_PAYLOAD_LEN: usize = 125;

pub struct WebsocketStream {
    stream: Box<dyn AsyncStream>,
    is_client: bool,
    ping_type: WebsocketPingType,
    process_buffered: bool,

    read_state: ReadState,
    frame: IncomingFrame,

    unprocessed_buf: Box<[u8]>,
    unprocessed_start_offset: usize,
    unprocessed_end_offset: usize,

    write_frame: Box<[u8]>,
    write_frame_start_offset: usize,
    write_frame_end_offset: usize,
    write_shutdown: bool,
    write_waiter: Option<Waker>,
    close_reply: Option<CloseReply>,

    ping_data: Box<[u8]>,
    ping_data_size: usize,
    pending_write_pong: bool,
}

#[derive(Debug, PartialEq)]
enum ReadState {
    Init,
    ReadLength { length_bytes_len: usize },
    ReadMask,
    ReadBinaryContent,
    ReadPingContent,
    ReadCloseContent,
    SkipContent,
    Closed(Option<io::ErrorKind>),
}

struct CloseReply {
    stage: CloseStage,
    deadline: Pin<Box<tokio::time::Sleep>>,
    wake: Arc<CloseWake>,
}

enum CloseStage {
    Queue(Option<[u8; 2]>),
    Flush,
    Shutdown,
}

#[derive(Default)]
struct CloseWake {
    reader: AtomicWaker,
    writer: AtomicWaker,
}

impl ArcWake for CloseWake {
    fn wake_by_ref(this: &Arc<Self>) {
        this.reader.wake();
        this.writer.wake();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpCode {
    Continue,
    Text,
    Binary,
    Close,
    Ping,
    Pong,
    Unknown(u8),
}

impl OpCode {
    pub fn from(code: u8) -> Self {
        match code {
            0 => OpCode::Continue,
            1 => OpCode::Text,
            2 => OpCode::Binary,
            8 => OpCode::Close,
            9 => OpCode::Ping,
            10 => OpCode::Pong,
            _ => OpCode::Unknown(code),
        }
    }

    fn is_control(self) -> bool {
        match self {
            OpCode::Close | OpCode::Ping | OpCode::Pong => true,
            OpCode::Unknown(code) => code >= 8,
            OpCode::Continue | OpCode::Text | OpCode::Binary => false,
        }
    }
}

struct IncomingFrame {
    masked: bool,
    opcode: OpCode,
    length: u64,
    mask: [u8; 4],
    mask_offset: usize,
}
impl Default for IncomingFrame {
    fn default() -> Self {
        Self {
            masked: false,
            opcode: OpCode::Unknown(99),
            length: 0,
            mask: [0u8; 4],
            mask_offset: 0,
        }
    }
}
fn buffer_with_prefix(unprocessed_data: &[u8]) -> Box<[u8]> {
    let mut unprocessed_buf = allocate_vec(16384.max(unprocessed_data.len())).into_boxed_slice();
    unprocessed_buf[..unprocessed_data.len()].copy_from_slice(unprocessed_data);
    unprocessed_buf
}
mod receive;
mod send;
impl WebsocketStream {
    pub fn new(
        stream: Box<dyn AsyncStream>,
        is_client: bool,
        ping_type: WebsocketPingType,
        unprocessed_data: &[u8],
    ) -> Self {
        Self {
            stream,
            is_client,
            ping_type,
            process_buffered: !unprocessed_data.is_empty(),
            read_state: ReadState::Init,
            frame: IncomingFrame::default(),
            unprocessed_buf: buffer_with_prefix(unprocessed_data),
            unprocessed_start_offset: 0,
            unprocessed_end_offset: unprocessed_data.len(),
            write_frame: allocate_vec(32768).into_boxed_slice(),
            write_frame_start_offset: 0,
            write_frame_end_offset: 0,
            write_shutdown: false,
            write_waiter: None,
            close_reply: None,
            ping_data: allocate_vec(MAX_CONTROL_PAYLOAD_LEN).into_boxed_slice(),
            ping_data_size: 0,
            pending_write_pong: false,
        }
    }

    fn poll_finish_close(
        &mut self,
        cx: &mut Context<'_>,
        stage: &mut CloseStage,
    ) -> Poll<io::Result<()>> {
        if let CloseStage::Queue(status) = stage {
            ready!(self.poll_write_buffer(cx))?;
            let payload = status.as_ref().map_or(&[][..], |bytes| bytes.as_slice());
            self.write_frame_end_offset =
                pack_frame(0x08, self.is_client, payload, &mut self.write_frame);
            *stage = CloseStage::Flush;
        }
        if matches!(stage, CloseStage::Flush) {
            ready!(self.poll_write_buffer(cx))?;
            ready!(Pin::new(&mut self.stream).poll_flush(cx))?;
            *stage = CloseStage::Shutdown;
        }
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    fn poll_close(&mut self, cx: &mut Context<'_>, read: bool) -> Poll<io::Result<()>> {
        let Some(mut reply) = self.close_reply.take() else {
            return Poll::Ready(self.close_result());
        };
        if read {
            reply.wake.reader.register(cx.waker());
        } else {
            reply.wake.writer.register(cx.waker());
        }
        let progress = self.poll_reply(&mut reply);
        let Poll::Ready(result) = progress else {
            self.close_reply = Some(reply);
            return Poll::Pending;
        };
        // A peer may close its transport before it can read the reply. The read side
        // still reaches EOF, and further writes would violate the Close handshake.
        self.read_state = ReadState::Closed(result.err().map(|error| error.kind()));
        CloseWake::wake_by_ref(&reply.wake);
        Poll::Ready(self.close_result())
    }
    fn poll_reply(&mut self, reply: &mut CloseReply) -> Poll<io::Result<()>> {
        let waker = waker_ref(&reply.wake);
        let mut close_cx = Context::from_waker(&waker);
        match self.poll_finish_close(&mut close_cx, &mut reply.stage) {
            Poll::Pending if reply.deadline.as_mut().poll(&mut close_cx).is_ready() => {
                Poll::Ready(Err(io::Error::from(io::ErrorKind::TimedOut)))
            }
            progress => progress,
        }
    }

    fn close_result(&self) -> io::Result<()> {
        match self.read_state {
            ReadState::Closed(Some(kind)) => {
                Err(io::Error::new(kind, "WebSocket Close reply failed"))
            }
            _ => Ok(()),
        }
    }
}
impl AsyncStream for WebsocketStream {
    fn flow(&self) -> Option<&std::sync::Arc<crate::control::flows::FlowEntry>> {
        self.stream.flow()
    }
    fn local_addr(&self) -> Option<std::net::SocketAddr> {
        self.stream.local_addr()
    }
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.stream.peer_addr()
    }
}

#[inline]
fn pack_frame(opcode: u8, use_mask: bool, input: &[u8], output: &mut [u8]) -> usize {
    let input_len = input.len();

    // 0x80 is final
    output[0] = opcode | 0x80;

    let mut offset = write_length(input_len, output);
    let mask = use_mask.then(|| {
        let mask_bytes = write_mask(output, offset);
        offset += 4;
        mask_bytes
    });
    if input_len > 0 {
        output[offset..offset + input_len].copy_from_slice(input);
        if let Some(mask_bytes) = mask {
            apply_mask(&mut output[offset..offset + input_len], &mask_bytes, 0);
        }
    }

    offset + input_len
}

fn write_mask(output: &mut [u8], offset: usize) -> [u8; 4] {
    // set the masking bit
    output[1] |= 0x80;

    let mut mask_bytes = [0u8; 4];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut mask_bytes);

    output[offset..offset + 4].copy_from_slice(&mask_bytes);
    mask_bytes
}
fn write_length(input_len: usize, output: &mut [u8]) -> usize {
    if input_len < 126 {
        output[1] = input_len as u8;
        2
    } else if input_len <= 65535 {
        output[1] = 0x7e;
        let size_bytes = (input_len as u16).to_be_bytes();
        output[2..4].copy_from_slice(&size_bytes);
        4
    } else {
        output[1] = 0x7f;
        let size_bytes = (input_len as u64).to_be_bytes();
        output[2..10].copy_from_slice(&size_bytes);
        10
    }
}
/// XORs `bytes` with `mask`, starting `offset` bytes into the mask.
fn apply_mask(bytes: &mut [u8], mask: &[u8; 4], offset: usize) {
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte ^= mask[(offset + i) % 4];
    }
}

#[cfg(test)]
mod tests;
