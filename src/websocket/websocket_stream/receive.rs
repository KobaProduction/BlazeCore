use super::*;
impl WebsocketStream {
    fn unprocessed_len(&self) -> usize {
        self.unprocessed_end_offset - self.unprocessed_start_offset
    }

    fn consume_unprocessed(&mut self, len: usize) {
        self.unprocessed_start_offset += len;
        if self.unprocessed_start_offset == self.unprocessed_end_offset {
            self.unprocessed_start_offset = 0;
            self.unprocessed_end_offset = 0;
        }
    }

    /// How much of the current frame's remaining payload is buffered.
    fn buffered_payload_len(&self) -> usize {
        std::cmp::min(self.unprocessed_len() as u64, self.frame.length) as usize
    }

    fn consume_payload(&mut self, len: usize) {
        self.consume_unprocessed(len);
        self.frame.length -= len as u64;
    }

    /// Unmasks the next `len` buffered payload bytes in place and returns their range in
    /// `unprocessed_buf`.
    fn unmask_payload(&mut self, len: usize) -> std::ops::Range<usize> {
        let payload = self.unprocessed_start_offset..self.unprocessed_start_offset + len;
        if self.frame.masked {
            apply_mask(
                &mut self.unprocessed_buf[payload.clone()],
                &self.frame.mask,
                self.frame.mask_offset,
            );
            self.frame.mask_offset = (self.frame.mask_offset + len) % 4;
        }
        payload
    }

    fn step_init(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> std::io::Result<()> {
        if self.unprocessed_len() < 2 {
            return Ok(());
        }

        let first = self.unprocessed_buf[self.unprocessed_start_offset];
        let second = self.unprocessed_buf[self.unprocessed_start_offset + 1];
        self.consume_unprocessed(2);

        let length = self.parse_header(first, second)?;
        if length < 126 {
            self.frame.length = u64::from(length);
            return self.step_mask_or_content(cx, buf);
        }
        let length_bytes_len = if length == 126 { 2 } else { 8 };
        self.read_state = ReadState::ReadLength { length_bytes_len };
        self.step_read_length(cx, buf, length_bytes_len)
    }
    fn parse_header(&mut self, first: u8, second: u8) -> io::Result<u8> {
        let read_frame_final = first & 0x80 != 0;

        self.frame.masked = second & 0x80 != 0;
        // Shadowrocket sometimes sends unmasked data frames.
        self.frame.opcode = OpCode::from(first & 0x0f);
        let length = second & 0x7f;
        if self.frame.opcode == OpCode::Close {
            self.validate_close_header(first, length)?;
        }

        if !read_frame_final
            && self.frame.opcode != OpCode::Binary
            && self.frame.opcode != OpCode::Continue
        {
            return Err(std::io::Error::other(format!(
                "cannot handle non-final frames of type {:?}",
                self.frame.opcode
            )));
        }
        Ok(length)
    }

    fn step_read_length(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
        length_bytes_len: usize,
    ) -> std::io::Result<()> {
        if self.unprocessed_len() < length_bytes_len {
            return Ok(());
        }
        self.consume_length(length_bytes_len)?;
        self.step_mask_or_content(cx, buf)
    }
    fn consume_length(&mut self, length_bytes_len: usize) -> io::Result<()> {
        let length_bytes = &self.unprocessed_buf
            [self.unprocessed_start_offset..self.unprocessed_start_offset + length_bytes_len];
        let mut length = 0u64;
        for b in length_bytes {
            length = (length << 8) | (*b as u64);
        }
        self.frame.length = length;
        self.consume_unprocessed(length_bytes_len);

        if self.frame.length > 0x7fffffffffffffffu64 {
            return Err(std::io::Error::other(format!(
                "Invalid frame length ({})",
                self.frame.length
            )));
        }
        Ok(())
    }
    fn step_mask_or_content(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> io::Result<()> {
        if self.frame.masked {
            self.read_state = ReadState::ReadMask;
            self.step_read_mask(cx, buf)
        } else {
            self.step_check_content(cx, buf)
        }
    }

    fn step_read_mask(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::io::Result<()> {
        if self.unprocessed_len() < 4 {
            return Ok(());
        }

        let mask_bytes =
            &self.unprocessed_buf[self.unprocessed_start_offset..self.unprocessed_start_offset + 4];
        self.frame.mask.copy_from_slice(mask_bytes);
        self.frame.mask_offset = 0;
        self.consume_unprocessed(4);

        self.step_check_content(cx, buf)
    }

    fn step_check_content(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::io::Result<()> {
        if self.frame.opcode.is_control() && self.frame.length > MAX_CONTROL_PAYLOAD_LEN as u64 {
            return Err(std::io::Error::other(format!(
                "control frame payload too large ({})",
                self.frame.length
            )));
        }
        match self.frame.opcode {
            OpCode::Binary | OpCode::Continue => self.begin_binary(cx, buf),
            OpCode::Ping => self.begin_ping(cx, buf),
            OpCode::Close => {
                self.read_state = ReadState::ReadCloseContent;
                self.step_read_close_content()
            }
            other => {
                if other != OpCode::Pong {
                    warn!("Ignoring unknown frame type: {:?}", self.frame.opcode);
                }
                self.skip_frame(cx, buf)
            }
        }
    }
    fn begin_binary(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> io::Result<()> {
        if self.frame.length == 0 {
            self.read_state = ReadState::Init;
            self.step_init(cx, buf)
        } else {
            self.read_state = ReadState::ReadBinaryContent;
            self.step_read_binary_content(buf);
            Ok(())
        }
    }

    fn begin_ping(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> io::Result<()> {
        // Reset ping data size, either so that we write
        // the correct pong frame if there's no data, or so
        // that we start from 0 offset in step_read_ping_content.
        self.ping_data_size = 0;

        if self.frame.length == 0 {
            self.read_state = ReadState::Init;
            self.pending_write_pong = true;
            self.step_init(cx, buf)
        } else {
            // Make sure we aren't writing pongs when we're reading new ping data.
            self.pending_write_pong = false;
            self.read_state = ReadState::ReadPingContent;
            self.step_read_ping_content(cx, buf)
        }
    }

    fn skip_frame(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> io::Result<()> {
        // We don't keep track if we're expecting a pong, because
        // it's allowed for the other side to only respond to the latest
        // ping, ie. we could send 5 pings and only 1 pong response arrives.
        // So it's hard to keep track of if a pong is "valid".
        // https://www.rfc-editor.org/rfc/rfc6455.html#section-5.5.3

        // Unsolicited pongs are heartbeats and may carry any payload; skip it.
        if self.frame.length == 0 {
            self.read_state = ReadState::Init;
            self.step_init(cx, buf)
        } else {
            self.read_state = ReadState::SkipContent;
            self.step_skip_content(cx, buf)
        }
    }
    fn validate_close_header(&mut self, first: u8, length: u8) -> io::Result<()> {
        if first & 0xf0 != 0x80
            || length == 1
            || usize::from(length) > MAX_CONTROL_PAYLOAD_LEN
            || self.frame.masked == self.is_client
        {
            self.read_state = ReadState::Closed(None);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid WebSocket Close header",
            ));
        }
        Ok(())
    }

    fn step_read_close_content(&mut self) -> io::Result<()> {
        let length = self.frame.length as usize;
        if self.unprocessed_len() < length {
            return Ok(());
        }

        self.read_state = ReadState::Closed(None);
        let payload = self.unmask_payload(length);
        let status = close_status(&self.unprocessed_buf[payload])?;
        self.consume_payload(length);
        if !self.write_shutdown {
            self.queue_close(status);
        }
        Ok(())
    }
    fn queue_close(&mut self, status: Option<[u8; 2]>) {
        let wake = Arc::<CloseWake>::default();
        if let Some(waiter) = self.write_waiter.take() {
            wake.writer.register(&waiter);
        }
        self.close_reply = Some(CloseReply {
            stage: CloseStage::Queue(status),
            deadline: Box::pin(tokio::time::sleep(crate::util::SHUTDOWN_TIMEOUT)),
            wake,
        });
    }
    fn step_skip_content(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::io::Result<()> {
        let skip_amount = self.buffered_payload_len();
        self.consume_payload(skip_amount);
        if self.frame.length > 0 {
            return Ok(());
        }

        self.read_state = ReadState::Init;
        self.step_init(cx, buf)
    }

    fn step_read_ping_content(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::io::Result<()> {
        let read_amount = self.buffered_payload_len();
        if read_amount == 0 {
            return Ok(());
        }

        self.append_ping(read_amount);
        if self.frame.length == 0 {
            self.read_state = ReadState::Init;
            // this previously tried to pack_write_pong_frame right away - but there's no
            // point in doing it, because copy_bidirectional wouldn't know there's anything
            // to flush unless poll_write or poll_write_ping is called anyway.
            self.pending_write_pong = true;
            return self.step_init(cx, buf);
        }

        Ok(())
    }
    fn append_ping(&mut self, read_amount: usize) {
        let payload = self.unmask_payload(read_amount);
        self.ping_data[self.ping_data_size..self.ping_data_size + read_amount]
            .copy_from_slice(&self.unprocessed_buf[payload]);
        self.ping_data_size += read_amount;
        self.consume_payload(read_amount);
    }
    fn step_read_binary_content(&mut self, buf: &mut ReadBuf<'_>) {
        let available_space = buf.remaining();
        if available_space == 0 {
            // it's possible that we looped through all the steps and ended up in read content
            // with no space.
            return;
        }

        let read_amount = std::cmp::min(self.buffered_payload_len(), available_space);
        if read_amount == 0 {
            return;
        }

        let payload = self.unmask_payload(read_amount);
        buf.put_slice(&self.unprocessed_buf[payload]);
        self.consume_payload(read_amount);

        if self.frame.length == 0 {
            self.read_state = ReadState::Init;
            self.process_buffered = self.unprocessed_len() > 0;
        }
    }
    fn poll_receive(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        if std::mem::take(&mut self.process_buffered) {
            return Poll::Ready(Ok(true));
        }
        if self.unprocessed_start_offset * 2 > self.unprocessed_buf.len() {
            self.reset_unprocessed_buf_offset();
        }
        let mut read_buf = ReadBuf::new(&mut self.unprocessed_buf[self.unprocessed_end_offset..]);
        ready!(Pin::new(&mut self.stream).poll_read(cx, &mut read_buf))?;
        let length = read_buf.filled().len();
        self.unprocessed_end_offset += length;
        self.check_eof(length)?;
        Poll::Ready(Ok(length > 0))
    }
    fn check_eof(&mut self, length: usize) -> io::Result<()> {
        if length == 0 && self.frame.opcode == OpCode::Close && self.read_state != ReadState::Init {
            self.read_state = ReadState::Closed(None);
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated WebSocket Close",
            ));
        }
        Ok(())
    }
    fn step_read(&mut self, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> io::Result<()> {
        match self.read_state {
            ReadState::Init => self.step_init(cx, buf),
            ReadState::ReadLength { length_bytes_len } => {
                self.step_read_length(cx, buf, length_bytes_len)
            }
            ReadState::ReadMask => self.step_read_mask(cx, buf),
            ReadState::SkipContent => self.step_skip_content(cx, buf),
            ReadState::ReadBinaryContent => {
                self.step_read_binary_content(buf);
                Ok(())
            }
            ReadState::ReadPingContent => self.step_read_ping_content(cx, buf),
            ReadState::ReadCloseContent => self.step_read_close_content(),
            ReadState::Closed(_) => unreachable!(),
        }
    }
    fn reset_unprocessed_buf_offset(&mut self) {
        assert!(
            self.unprocessed_start_offset > 0
                && self.unprocessed_end_offset > self.unprocessed_start_offset
        );

        self.unprocessed_buf.copy_within(
            self.unprocessed_start_offset..self.unprocessed_end_offset,
            0,
        );
        self.unprocessed_end_offset -= self.unprocessed_start_offset;
        self.unprocessed_start_offset = 0;
    }
}

fn close_status(payload: &[u8]) -> io::Result<Option<[u8; 2]>> {
    if payload.is_empty() {
        return Ok(None);
    }
    let [high, low, reason @ ..] = payload else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid WebSocket Close payload",
        ));
    };
    let status = [*high, *low];
    let code = u16::from_be_bytes(status);
    if !matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
        || std::str::from_utf8(reason).is_err()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid WebSocket Close payload",
        ));
    }
    Ok(Some(status))
}

impl AsyncRead for WebsocketStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // Callers such as tokio's read_to_end pass buffers that already hold data.
        let filled_before = buf.filled().len();

        // If there is unprocessed data and we are reading content, it must be because there
        // is data still to be read, but the passed in `buf` from the previous iteration
        // didn't have enough space to read it all.
        if this.unprocessed_end_offset > 0 && this.read_state == ReadState::ReadBinaryContent {
            this.step_read_binary_content(buf);
            assert!(buf.filled().len() > filled_before);
            return Poll::Ready(Ok(()));
        }

        this.poll_payload(cx, buf, filled_before)
    }
}
impl WebsocketStream {
    fn poll_payload(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
        filled_before: usize,
    ) -> Poll<io::Result<()>> {
        loop {
            if matches!(self.read_state, ReadState::Closed(_)) {
                return self.poll_close(cx, true).map(|_| Ok(()));
            }
            if !ready!(self.poll_receive(cx))? {
                return Poll::Ready(Ok(()));
            }
            self.step_read(cx, buf)?;
            if buf.filled().len() > filled_before {
                return Poll::Ready(Ok(()));
            }
        }
    }
}
