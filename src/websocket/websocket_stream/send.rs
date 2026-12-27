use super::*;
impl WebsocketStream {
    fn pack_write_ping_frame(&mut self) -> bool {
        let available_space = self.write_frame.len() - self.write_frame_end_offset;
        if available_space < 6 {
            return false;
        }

        let written = pack_frame(
            0x09,
            self.is_client,
            &[],
            &mut self.write_frame[self.write_frame_end_offset..],
        );
        self.write_frame_end_offset += written;

        true
    }

    fn pack_write_empty_frame(&mut self) -> bool {
        let available_space = self.write_frame.len() - self.write_frame_end_offset;
        if available_space < 6 {
            return false;
        }

        // 0x02 is binary
        let written = pack_frame(
            0x02,
            self.is_client,
            &[],
            &mut self.write_frame[self.write_frame_end_offset..],
        );
        self.write_frame_end_offset += written;

        true
    }

    fn pack_write_pong_frame(&mut self) -> bool {
        let available_space = self.write_frame.len() - self.write_frame_end_offset;

        // up to 14 bytes for header and mask
        if available_space < self.ping_data_size + 14 {
            return false;
        }

        let written = pack_frame(
            0x0a,
            self.is_client,
            &self.ping_data[0..self.ping_data_size],
            &mut self.write_frame[self.write_frame_end_offset..],
        );
        self.write_frame_end_offset += written;

        true
    }

    fn pack_write_frame(&mut self, input: &[u8]) -> usize {
        let available_space = self.write_frame.len() - self.write_frame_end_offset;

        // we need up to 14 bytes just for the header and mask.
        if available_space < 40 {
            return 0;
        }

        let pack_amount = std::cmp::min(input.len(), available_space - 14);

        // 0x02 is binary
        let written = pack_frame(
            0x02,
            self.is_client,
            &input[0..pack_amount],
            &mut self.write_frame[self.write_frame_end_offset..],
        );
        self.write_frame_end_offset += written;

        pack_amount
    }

    fn do_write_frame(&mut self, cx: &mut Context<'_>) -> std::io::Result<()> {
        loop {
            let remaining_data =
                &self.write_frame[self.write_frame_start_offset..self.write_frame_end_offset];
            let written = match Pin::new(&mut self.stream).poll_write(cx, remaining_data) {
                Poll::Ready(result) => result?,
                Poll::Pending => break,
            };
            if self.advance_write(written)? {
                break;
            }
        }

        Ok(())
    }

    fn advance_write(&mut self, written: usize) -> io::Result<bool> {
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "write frame eof",
            ));
        }

        self.write_frame_start_offset += written;
        if self.write_frame_start_offset == self.write_frame_end_offset {
            self.write_frame_start_offset = 0;
            self.write_frame_end_offset = 0;
            return Ok(true);
        }
        Ok(false)
    }
    pub(super) fn poll_write_buffer(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_frame_end_offset > 0 {
            self.do_write_frame(cx)?;
            if self.write_frame_end_offset > 0 {
                return Poll::Pending;
            }
        }
        Poll::Ready(Ok(()))
    }

    fn wait_for_write<T>(&mut self, cx: &Context<'_>) -> Poll<io::Result<T>> {
        // The Close reply may replace the lower transport's write waker.
        self.write_waiter = Some(cx.waker().clone());
        Poll::Pending
    }

    fn poll_flush_data(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_write_buffer(cx))?;
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_pending_pong(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.pending_write_pong {
            return Poll::Ready(Ok(()));
        }
        if !self.pack_write_pong_frame() {
            self.do_write_frame(cx)?;
            if !self.pack_write_pong_frame() {
                return Poll::Pending;
            }
        }
        self.pending_write_pong = false;
        Poll::Ready(Ok(()))
    }
    fn write_frames(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let mut written = 0;
        while written < buf.len() {
            written += self.pack_write_frame(&buf[written..]);
            self.do_write_frame(cx)?;
            if self.write_frame_end_offset > 0 {
                break;
            }
        }

        if written > 0 {
            Poll::Ready(Ok(written))
        } else {
            self.wait_for_write(cx)
        }
    }
    fn queue_ping(&mut self) -> bool {
        if self.pending_write_pong {
            let written = self.pack_write_pong_frame();
            // A full queue defers the pong until space becomes available.
            self.pending_write_pong = !written;
            return written;
        }
        if self.write_frame_end_offset > 0 {
            return false;
        }
        let written = match self.ping_type {
            WebsocketPingType::PingFrame => self.pack_write_ping_frame(),
            WebsocketPingType::EmptyFrame => self.pack_write_empty_frame(),
            _ => {
                panic!("Unexpected ping type: {:?}", self.ping_type);
            }
        };

        // the write frame should be empty so there should always be space.
        assert!(written);
        true
    }
}

impl AsyncWrite for WebsocketStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if matches!(this.read_state, ReadState::Closed(_)) {
            ready!(this.poll_close(cx, false))?;
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        if this.write_shutdown {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::BrokenPipe)));
        }
        this.write_waiter = None;
        if this.poll_pending_pong(cx)?.is_pending() {
            return this.wait_for_write(cx);
        }
        this.write_frames(cx, buf)
    }
    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();

        if matches!(this.read_state, ReadState::Closed(_)) {
            return this.poll_close(cx, false);
        }
        if this.write_shutdown {
            return Poll::Ready(Ok(()));
        }

        this.write_waiter = None;
        match this.poll_flush_data(cx) {
            Poll::Pending => this.wait_for_write(cx),
            result => result,
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if matches!(self.read_state, ReadState::Closed(_)) && !self.write_shutdown {
            return self.poll_close(cx, false);
        }
        if !self.write_shutdown {
            ready!(self.as_mut().poll_flush(cx))?;
            self.write_shutdown = true;
        }
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

impl AsyncPing for WebsocketStream {
    fn supports_ping(&self) -> bool {
        self.ping_type != WebsocketPingType::Disabled
            && !self.write_shutdown
            && !matches!(self.read_state, ReadState::Closed(_))
    }

    fn poll_write_ping(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<bool>> {
        let this = self.get_mut();

        if this.write_shutdown || matches!(this.read_state, ReadState::Closed(_)) {
            return Poll::Ready(Ok(false));
        }

        Poll::Ready(Ok(this.queue_ping()))
    }
}
