use super::*;

pub(super) async fn read_bi(
    mut stream: BufferedBi,
    staging: Staging,
    authenticated: CancellationToken,
) -> io::Result<Option<BufferedBi>> {
    let mut tail = None;
    loop {
        let chunk = tokio::select! {
            biased;
            _ = authenticated.cancelled() => break,
            result = stream.recv.read_chunk(4096, true) => result,
        };
        let Ok(chunk) = chunk else { return Ok(None) };
        let Some(chunk) = chunk else { break };
        if stream.append(&staging, &mut tail, chunk.bytes).is_none() {
            log::debug!("Rejecting pre-auth TUIC TCP stream: staging budget exhausted");
            return Ok(None);
        }
        tokio::task::consume_budget().await;
    }
    stream.prefix.extend(tail.map(Bytes::from_owner));
    Ok(Some(stream))
}

impl Staging {
    // Coalesce tiny reads so buffer metadata cannot grow once per received byte.
    fn buffer(&self) -> Option<ChargedBytes> {
        let available = self
            .budget
            .limit()
            .unwrap()
            .saturating_sub(self.budget.snapshot().active);
        if available == 0 {
            return None;
        }
        let mut data = allocate(available.min(4096), &self.budget, &self.resources)?;
        data.filled = 0;
        Some(data)
    }
}
pub(in crate::tuic_server) struct BufferedBi {
    send: ResetOnDrop,
    recv: quinn::RecvStream,
    peer: std::net::SocketAddr,
    pub(super) prefix: VecDeque<Bytes>,
}

impl BufferedBi {
    fn append(
        &mut self,
        staging: &Staging,
        tail: &mut Option<ChargedBytes>,
        mut bytes: Bytes,
    ) -> Option<()> {
        while !bytes.is_empty() {
            if tail.is_none() {
                *tail = Some(staging.buffer()?)
            }
            let data = tail.as_mut().unwrap();
            let len = bytes.len().min(data.bytes.len() - data.filled);
            data.bytes[data.filled..data.filled + len].copy_from_slice(&bytes[..len]);
            data.filled += len;
            bytes.advance(len);
            if data.filled == data.bytes.len() {
                self.prefix
                    .push_back(Bytes::from_owner(tail.take().unwrap()));
            }
        }
        Some(())
    }
    pub fn new(
        send: quinn::SendStream,
        recv: quinn::RecvStream,
        peer: std::net::SocketAddr,
    ) -> Self {
        Self {
            send: ResetOnDrop(Some(send)),
            recv,
            peer,
            prefix: VecDeque::new(),
        }
    }

    pub fn into_stream(mut self) -> Box<dyn AsyncStream> {
        Box::new(BufferedStream {
            inner: QuicStream::from(self.send.0.take().unwrap(), self.recv).with_peer(self.peer),
            prefix: self.prefix,
        })
    }
}

struct BufferedStream {
    inner: QuicStream,
    prefix: VecDeque<Bytes>,
}

impl AsyncRead for BufferedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Some(prefix) = self.prefix.front_mut() {
            let len = prefix.len().min(buf.remaining());
            buf.put_slice(&prefix[..len]);
            prefix.advance(len);
            if prefix.is_empty() {
                self.prefix.pop_front();
            }
            Poll::Ready(Ok(()))
        } else {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
}

impl AsyncWrite for BufferedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

impl AsyncPing for BufferedStream {
    fn supports_ping(&self) -> bool {
        false
    }
    fn poll_write_ping(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<bool>> {
        Poll::Ready(Ok(false))
    }
}

impl AsyncStream for BufferedStream {
    fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.inner.peer_addr()
    }
}
