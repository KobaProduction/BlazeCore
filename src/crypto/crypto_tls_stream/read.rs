use super::*;
impl<IO: AsyncStream> CryptoTlsStream<IO> {
    pub(in crate::crypto) fn poll_receive_tls(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<usize>> {
        let n = ready!(self.poll_input(cx))?;
        if n != 0 {
            let plaintext_len = self
                .session
                .process_new_packets()
                .map_err(|error| self.packet_error(error))?;
            log::trace!("TLS received {n} bytes, {plaintext_len} plaintext bytes available");
        }
        Poll::Ready(Ok(n))
    }
    fn poll_input(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        match &mut self.input {
            TlsInput::Stream => self.poll_stream(cx),
            TlsInput::Records { deframer, preserve } => {
                let mut scratch = [0; 4096];
                let record =
                    ready!(deframer.poll_read_record(&mut self.io, cx, &mut scratch, *preserve))?;
                self.release_empty_deframer();
                Poll::Ready(self.process_record(record))
            }
            TlsInput::Raw(_) => unreachable!("raw input bypasses TLS"),
        }
    }
    fn poll_stream(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let mut adapter = SyncReadAdapter {
            io: &mut self.io,
            cx,
        };
        match self.session.read_tls(&mut adapter) {
            Ok(n) => Poll::Ready(Ok(n)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            Err(error) => Poll::Ready(Err(error)),
        }
    }
    fn process_record(&mut self, record: Option<Bytes>) -> io::Result<usize> {
        match record {
            Some(record) => {
                self.session
                    .feed(&record)
                    .map_err(|error| self.packet_error(error))?;
                Ok(record.len())
            }
            // rustls must see physical EOF to report missing close_notify.
            None => self.session.read_tls(&mut io::empty()),
        }
    }
    fn packet_error(&self, error: io::Error) -> io::Error {
        if !self.session.is_reality() {
            return error;
        }
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "reality {} error processing new packets: {:?}",
                if self.session.is_server() {
                    "server"
                } else {
                    "client"
                },
                error
            ),
        )
    }
    fn plaintext(&mut self, buf: &mut ReadBuf<'_>) -> io::Result<bool> {
        // Deliver plaintext before consuming another outer record. DIRECT may
        // be in these bytes, with opaque data immediately after that record.
        let mut reader = self.session.reader();
        match reader.fill_buf() {
            Ok(available) if !available.is_empty() => {
                let len = buf.remaining().min(available.len());
                buf.put_slice(&available[..len]);
                reader.consume(len);
                Ok(true)
            }
            Ok(_) => {
                self.state.shutdown_read();
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(error) => Err(error),
        }
    }
    fn poll_decrypt(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        while !self.plaintext(buf)? {
            if let Err(error) = ready!(self.poll_receive_tls(cx)) {
                if let Some(writer) = self.writer_waker.take() {
                    writer.wake();
                }
                let _ = self.poll_drain_tls_inner(cx);
                return Poll::Ready(Err(error));
            }
        }
        Poll::Ready(Ok(()))
    }
}
impl<IO: AsyncStream> AsyncRead for CryptoTlsStream<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 || !this.state.readable() {
            return Poll::Ready(Ok(()));
        }
        if let TlsInput::Raw(pending) = &mut this.input {
            if !pending.is_empty() {
                let len = buf.remaining().min(pending.len());
                buf.put_slice(&pending[..len]);
                pending.advance(len);
                return Poll::Ready(Ok(()));
            }
            return Pin::new(&mut this.io).poll_read(cx, buf);
        }
        this.poll_decrypt(cx, buf)
    }
}
