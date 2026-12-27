use super::*;
use std::task::Context;
use tokio::time::{Interval, Sleep};

enum Write {
    Packet(Vec<u8>),
    Ping,
    Flush { packet: bool },
}
impl Write {
    fn poll(
        &self,
        stream: &mut dyn AsyncMessageStream,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        match self {
            Write::Packet(packet) => Pin::new(&mut *stream).poll_write_message(cx, packet),
            Write::Ping => Pin::new(&mut *stream)
                .poll_write_ping(cx)
                .map(|result| result.map(|_| ())),
            Write::Flush { .. } => Pin::new(&mut *stream).poll_flush_message(cx),
        }
    }
    fn next(&self) -> Option<Self> {
        match self {
            Write::Packet(_) => Some(Write::Flush { packet: true }),
            Write::Ping => Some(Write::Flush { packet: false }),
            Write::Flush { .. } => None,
        }
    }
}

struct Writer {
    pending: Option<Write>,
    deadline: Pin<Box<Sleep>>,
    ping: Interval,
}
impl Writer {
    fn new() -> Self {
        let mut ping = tokio::time::interval(PING_INTERVAL);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Flush protocol setup before dequeuing the first datagram.
        Self {
            pending: Some(Write::Flush { packet: false }),
            deadline: Box::pin(sleep(IO_TIMEOUT)),
            ping,
        }
    }

    fn dequeue(
        &mut self,
        stream: &dyn AsyncMessageStream,
        outgoing: &mut mpsc::Receiver<Vec<u8>>,
        cx: &mut Context<'_>,
    ) -> io::Result<()> {
        if self.pending.is_some() {
            return Ok(());
        }
        self.pending = match outgoing.poll_recv(cx) {
            Poll::Ready(Some(packet)) => Some(Write::Packet(packet)),
            Poll::Ready(None) => return Err(io::ErrorKind::BrokenPipe.into()),
            Poll::Pending if stream.supports_ping() && self.ping.poll_tick(cx).is_ready() => {
                Some(Write::Ping)
            }
            Poll::Pending => None,
        };
        if self.pending.is_some() {
            self.deadline.as_mut().reset(Instant::now() + IO_TIMEOUT);
        }
        Ok(())
    }

    fn poll(
        &mut self,
        stream: &mut dyn AsyncMessageStream,
        cx: &mut Context<'_>,
    ) -> io::Result<bool> {
        let Some(write) = &self.pending else {
            return Ok(false);
        };
        let ready = match write.poll(stream, cx) {
            Poll::Ready(result) => {
                result?;
                true
            }
            Poll::Pending => false,
        };
        if ready {
            self.pending = write.next();
        }
        if self.pending.is_some() && self.deadline.as_mut().poll(cx).is_ready() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "outer association write timed out",
            ));
        }
        Ok(ready)
    }

    fn has_packet(&self) -> bool {
        matches!(
            self.pending,
            Some(Write::Packet(_) | Write::Flush { packet: true })
        )
    }
}

fn read(
    worker: &Worker,
    stream: &mut dyn AsyncMessageStream,
    scratch: &mut [u8],
    cx: &mut Context<'_>,
) -> io::Result<bool> {
    let mut buffer = ReadBuf::new(scratch);
    let Poll::Ready(result) = Pin::new(&mut *stream).poll_read_message(cx, &mut buffer) else {
        return Ok(false);
    };
    result?;
    let bytes = buffer.filled();
    if bytes.is_empty() && stream.read_message_eof_on_empty() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    if !bytes.is_empty()
        && (bytes.len() > MAX_DATAGRAM
            || worker
                .incoming
                .try_send((bytes.to_vec(), worker.target))
                .is_err())
    {
        worker.drops.fetch_add(1, Ordering::Relaxed);
    }
    Ok(true)
}

fn progress(made_progress: bool) -> Poll<io::Result<()>> {
    if made_progress {
        Poll::Ready(Ok(()))
    } else {
        Poll::Pending
    }
}
pub(super) async fn run(
    worker: &Worker,
    stream: &mut dyn AsyncMessageStream,
    outgoing: &mut mpsc::Receiver<Vec<u8>>,
) -> io::Error {
    let mut scratch = vec![0; 65536];
    let mut writer = Writer::new();
    loop {
        tokio::task::consume_budget().await;
        let result: io::Result<()> = poll_fn(|cx| {
            let received = read(worker, stream, &mut scratch, cx)?;
            writer.dequeue(stream, outgoing, cx)?;
            let sent = writer.poll(stream, cx)?;
            progress(received || sent)
        })
        .await;
        if let Err(error) = result {
            if writer.has_packet() {
                worker.drops.fetch_add(1, Ordering::Relaxed);
            }
            return error;
        }
    }
}
