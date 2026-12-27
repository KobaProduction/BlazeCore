//! Frame encryption and pending transport writes.
use super::*;
fn seal_length(
    key: &mut SealingKey<IncreasingSequence>,
    output: &mut [u8],
    input_len: usize,
) -> Result<usize, Unspecified> {
    output[0] = (input_len >> 8) as u8;
    output[1] = (input_len & 0xff) as u8;

    let tag = key.seal_in_place_separate_tag(Aad::empty(), &mut output[0..2])?;

    output[2..2 + TAG_LEN].copy_from_slice(&tag.as_ref()[0..TAG_LEN]);
    Ok(2 + TAG_LEN)
}
impl ShadowsocksStream {
    fn encrypt_single(
        &mut self,
        input: &[u8],
        write_length_header: bool,
    ) -> std::result::Result<(), Unspecified> {
        let output = &mut self.tx.write_cache[self.tx.write_cache_end_offset..];
        let input_len = input.len();
        let mut written = if write_length_header {
            seal_length(&mut self.sealing_key, output, input_len)?
        } else {
            0
        };
        output[written..written + input_len].copy_from_slice(input);

        let tag = self
            .sealing_key
            .seal_in_place_separate_tag(Aad::empty(), &mut output[written..written + input_len])?;
        written += input_len;

        output[written..written + TAG_LEN].copy_from_slice(&tag.as_ref()[0..TAG_LEN]);

        self.tx.write_cache_end_offset += written + TAG_LEN;

        Ok(())
    }
    #[inline]
    fn do_write_cache(&mut self, cx: &mut Context<'_>) -> std::io::Result<bool> {
        loop {
            let pending = &self.tx.write_cache
                [self.tx.write_cache_start_offset..self.tx.write_cache_end_offset];
            let written = match Pin::new(&mut self.stream).poll_write(cx, pending) {
                Poll::Ready(result) => result?,
                Poll::Pending => return Ok(false),
            };
            if written == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF while writing cached encrypted data",
                ));
            }
            self.tx.write_cache_start_offset += written;
            if self.tx.write_cache_start_offset == self.tx.write_cache_end_offset {
                self.tx.write_cache_start_offset = 0;
                self.tx.write_cache_end_offset = 0;
                return Ok(true);
            }
        }
    }
    pub(super) fn process_write_header(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self.stream_type {
            ShadowsocksStreamType::Aead => self.legacy_header(buf),
            ShadowsocksStreamType::AEAD2022Server => self.response_header(buf),
            ShadowsocksStreamType::AEAD2022Client => self.request_header(buf),
        }
    }
    fn legacy_header(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.tx.write_cache[0..self.salt_len].copy_from_slice(&self.encrypt_iv);
        self.tx.write_cache_end_offset = self.salt_len;

        let handled_len = std::cmp::min(
            buf.len(),
            self.tx.write_cache.len() - self.tx.write_cache_end_offset - METADATA_SIZE,
        );
        assert!(handled_len > 0);

        self.encrypt_single(&buf[0..handled_len], true)
            .map_err(|_| std::io::Error::other("failed to encrypt initial packet"))?;

        Ok(handled_len)
    }
    fn response_header(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        assert!(!self.is_initial_read);

        let timestamp = self.unix_seconds()?;
        let decrypt_iv = self.decrypt_iv.take().unwrap();

        self.tx.write_cache[0..self.salt_len].copy_from_slice(&self.encrypt_iv);
        self.tx.write_cache_end_offset = self.salt_len;
        let mut response_header = self.response_prefix(timestamp, &decrypt_iv);
        let available =
            self.tx.write_cache.len() - self.salt_len - response_header.len() - 2 * TAG_LEN;
        let handled_len = buf.len().min(available);
        response_header[9 + self.salt_len..].copy_from_slice(&(handled_len as u16).to_be_bytes());
        self.encrypt_single(&response_header, false)
            .map_err(|_| std::io::Error::other("failed to encrypt response header"))?;

        self.encrypt_single(&buf[0..handled_len], false)
            .map_err(|_| std::io::Error::other("failed to encrypt initial server packet"))?;

        Ok(handled_len)
    }
    fn response_prefix(&self, timestamp: u64, decrypt_iv: &[u8]) -> Vec<u8> {
        let mut response_header = allocate_vec(1 + 8 + self.salt_len + 2);

        // HeaderTypeServerStream = 1
        response_header[0] = 1;
        response_header[1..9].copy_from_slice(&timestamp.to_be_bytes());
        response_header[9..9 + self.salt_len].copy_from_slice(decrypt_iv);
        response_header
    }
    fn request_header(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut request_header = [0; 1 + 8 + 2];
        let buf_len = buf.len();
        self.prepare_request(buf_len, request_header.len())?;
        // HeaderTypeClientStream = 0
        request_header[0] = 0;
        request_header[1..9].copy_from_slice(&self.unix_seconds()?.to_be_bytes());
        request_header[9..11].copy_from_slice(&(buf_len as u16).to_be_bytes());

        self.encrypt_single(&request_header, false)
            .map_err(|_| std::io::Error::other("failed to encrypt response header"))?;

        self.encrypt_single(buf, false)
            .map_err(|_| std::io::Error::other("failed to encrypt initial client packet"))?;

        Ok(buf_len)
    }
    fn prepare_request(&mut self, buf_len: usize, header_len: usize) -> std::io::Result<()> {
        let base_cache_len = self.stream_type.max_payload_len() + METADATA_SIZE;
        // The complete address/padding header must fit before any handshake bytes are queued.
        if buf_len > base_cache_len - self.salt_len - (header_len + TAG_LEN) - TAG_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Shadowsocks initial request is too large",
            ));
        }
        let headers = self.key.create_identity_headers(&self.encrypt_iv)?;
        self.queue_identities(base_cache_len, &headers)
    }
    fn queue_identities(&mut self, base_cache_len: usize, headers: &[u8]) -> std::io::Result<()> {
        let cache_len = base_cache_len
            .checked_add(headers.len())
            .ok_or_else(|| std::io::Error::other("Shadowsocks identity headers are too large"))?;
        if cache_len != self.tx.write_cache.len() {
            let mut cache = std::mem::take(&mut self.tx.write_cache).into_vec();
            cache
                .try_reserve_exact(cache_len - cache.len())
                .map_err(std::io::Error::other)?;
            cache.resize(cache_len, 0);
            self.tx.write_cache = cache.into_boxed_slice();
        }
        self.tx.write_cache[0..self.salt_len].copy_from_slice(&self.encrypt_iv);
        // EIH precedes the ordinary user-key AEAD chunks and consumes no AEAD nonce.
        self.tx.write_cache[self.salt_len..self.salt_len + headers.len()].copy_from_slice(headers);
        self.tx.write_cache_end_offset = self.salt_len + headers.len();
        Ok(())
    }
    fn poll_space(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<usize>> {
        let space = self.tx.write_cache.len() - self.tx.write_cache_end_offset;
        if space > METADATA_SIZE {
            return Poll::Ready(Ok(space - METADATA_SIZE));
        }
        if !self.do_write_cache(cx)? {
            return Poll::Pending;
        }
        assert!(self.tx.write_cache_start_offset == 0 && self.tx.write_cache_end_offset == 0);
        Poll::Ready(Ok(self.tx.write_cache.len() - METADATA_SIZE))
    }
    fn initial_message(&mut self, buf: &[u8]) -> Poll<std::io::Result<()>> {
        if matches!(self.stream_type, ShadowsocksStreamType::AEAD2022Server) && self.is_initial_read
        {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Shadowsocks response requires a request header",
            )));
        }
        self.reserve_message(buf);
        let handled_len = self.process_write_header(buf)?;
        assert!(handled_len == buf.len());
        self.is_initial_write = false;
        Poll::Ready(Ok(()))
    }
    fn reserve_message(&mut self, buf: &[u8]) {
        // Initial salt/header bytes share the cache with a whole message.
        let required = match self.stream_type {
            ShadowsocksStreamType::Aead => buf.len() + self.salt_len + METADATA_SIZE,
            ShadowsocksStreamType::AEAD2022Server => {
                buf.len() + 2 * self.salt_len + 11 + 2 * TAG_LEN
            }
            ShadowsocksStreamType::AEAD2022Client => self.tx.write_cache.len(),
        };
        if required > self.tx.write_cache.len() {
            let mut cache = std::mem::take(&mut self.tx.write_cache).into_vec();
            cache.resize(required, 0);
            self.tx.write_cache = cache.into_boxed_slice();
        }
    }
    fn message(&mut self, buf: &[u8]) -> Poll<std::io::Result<()>> {
        let write_cache_space = self.tx.write_cache.len() - self.tx.write_cache_end_offset;
        let packet_size = buf.len() + METADATA_SIZE;
        assert!(packet_size <= self.tx.write_cache.len());

        if packet_size > write_cache_space {
            return Poll::Pending;
        }

        self.encrypt_single(buf, true)
            .map_err(|_| std::io::Error::other("failed to encrypt packet"))?;

        Poll::Ready(Ok(()))
    }
}
impl AsyncWrite for ShadowsocksStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let count = if this.is_initial_write {
            let handled_len = this.process_write_header(buf)?;
            assert!(handled_len > 0 && this.tx.write_cache_end_offset > 0);
            this.is_initial_write = false;
            handled_len
        } else {
            let available = ready!(this.poll_space(cx))?;
            let size = buf
                .len()
                .min(available)
                .min(this.stream_type.max_payload_len());
            this.encrypt_single(&buf[..size], true)
                .map_err(|_| std::io::Error::other("failed to encrypt packet"))?;
            size
        };
        this.do_write_cache(cx)?;
        Poll::Ready(Ok(count))
    }
    fn poll_flush(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.tx.write_cache_end_offset == 0 {
            return Pin::new(&mut this.stream).poll_flush(cx);
        }
        while this.tx.write_cache_end_offset > 0 {
            match this.do_write_cache(cx) {
                Ok(all_written) => {
                    if !all_written {
                        return Poll::Pending;
                    }
                }
                Err(e) => {
                    return Poll::Ready(Err(e));
                }
            }
            ready!(Pin::new(&mut this.stream).poll_flush(cx))?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if self.tx.write_cache_end_offset > 0 && !self.do_write_cache(cx)? {
            return Poll::Pending;
        }
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
impl AsyncWriteMessage for ShadowsocksStream {
    fn poll_write_message(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();

        if buf.len() > this.stream_type.max_payload_len() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "Shadowsocks message exceeds the frame payload limit",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(()));
        }

        if this.is_initial_write {
            return this.initial_message(buf);
        }
        this.message(buf)
    }
}
