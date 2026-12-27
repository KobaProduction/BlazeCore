use super::*;
impl<IO: AsyncStream> CryptoTlsStream<IO> {
    fn poll_vectors(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        loop {
            let written = self.session.writer().write_vectored(bufs)?;
            let pending = match self.poll_drain_tls_inner(cx) {
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => false,
                Poll::Pending => true,
            };
            if written > 0 {
                return Poll::Ready(Ok(written));
            }
            if pending {
                return Poll::Pending;
            }
        }
    }
}
impl<IO: AsyncStream> CryptoTlsStream<IO> {
    pub fn start_raw_write(&mut self, final_plaintext: &[u8]) -> io::Result<()> {
        if self.write_raw {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "TLS output has already switched to raw mode",
            ));
        }

        self.raw_write_prefix = Some(self.final_flight(final_plaintext)?.into());
        self.write_raw = true;
        Ok(())
    }
    fn final_flight(&mut self, mut final_plaintext: &[u8]) -> io::Result<Vec<u8>> {
        // Freeze the final TLS flight before reads can queue alerts or KeyUpdate
        // responses. Reads remain independent while this prefix drains and flushes.
        let mut prefix = Vec::new();
        loop {
            while self.session.wants_write() {
                if self.session.write_tls(&mut prefix)? == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
            }
            if final_plaintext.is_empty() {
                break;
            }
            let written = self.session.writer().write(final_plaintext)?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            final_plaintext = &final_plaintext[written..];
            self.session.writer().flush()?;
        }
        Ok(prefix)
    }
    fn prepare_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.register_writer(cx);
        if !self.state.writeable() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "write side is shut down",
            )));
        }
        if self.write_raw && self.raw_write_prefix.is_some() {
            ready!(self.as_mut().poll_flush(cx))?;
        }
        Poll::Ready(Ok(()))
    }
}
impl<IO: AsyncStream> AsyncWrite for CryptoTlsStream<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.as_mut().prepare_write(cx))?;
        if self.write_raw {
            return Pin::new(&mut self.io).poll_write(cx, buf);
        }

        let mut pos = 0;
        while pos < buf.len() {
            pos += self.session.writer().write(&buf[pos..])?;
            match self.poll_drain_tls_inner(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending if pos == 0 => return Poll::Pending,
                Poll::Pending => return Poll::Ready(Ok(pos)),
            }
        }
        Poll::Ready(Ok(pos))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        ready!(self.as_mut().prepare_write(cx))?;
        if self.write_raw {
            return Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        }
        if bufs.iter().all(|buf| buf.is_empty()) {
            return Poll::Ready(Ok(0));
        }

        self.poll_vectors(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        if self.write_raw {
            self.io.is_write_vectored()
        } else {
            !self.session.is_reality()
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.register_writer(cx);
        if !self.write_raw {
            self.session.writer().flush()?;
        }
        ready!(self.poll_drain_tls_inner(cx))?;
        if self.write_raw || self.need_flush {
            ready!(Pin::new(&mut self.io).poll_flush(cx))?;
            self.raw_write_prefix = None;
            self.need_flush = false;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.register_writer(cx);
        if !self.write_raw {
            if self.state.writeable() {
                self.session.send_close_notify();
                self.state.shutdown_write();
            }
            // A failed ordinary TLS session still has output to send before writer.flush fails.
            ready!(self.poll_drain_tls_inner(cx))?;
            ready!(self.as_mut().poll_flush(cx))?;
        } else {
            ready!(self.as_mut().poll_flush(cx))?;
            self.state.shutdown_write();
        }
        match Pin::new(&mut self.io).poll_shutdown(cx) {
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::NotConnected => {
                Poll::Ready(Ok(()))
            }
            result => result,
        }
    }
}
