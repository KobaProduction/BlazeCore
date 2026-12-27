//! Partial frame input and authenticated payload delivery.
use super::*;
impl ShadowsocksStream {
    fn process_opening_key(&mut self) -> std::io::Result<()> {
        let decrypt_iv = &self.rx.unprocessed_buf[0..self.salt_len];
        let session_key = self.key.create_session_key(decrypt_iv);
        let unbound_key = UnboundKey::new(self.algorithm, &session_key).unwrap();
        let opening_key = OpeningKey::new(unbound_key, IncreasingSequence::new());
        self.opening_key = Some(opening_key);
        Ok(())
    }
    pub(super) fn try_decrypt(&mut self) -> std::io::Result<DecryptState> {
        let Some(pending_len) = self.pending_length()? else {
            return Ok(DecryptState::NeedData);
        };
        if self.available() < pending_len + TAG_LEN {
            return Ok(DecryptState::NeedData);
        }
        if self.rx.processed_end_offset + pending_len > self.rx.processed_buf.len() {
            return Ok(DecryptState::BufferFull);
        }
        self.rx.unprocessed_pending_len = None;
        self.open_payload(pending_len)?;
        self.admit_salt()?;
        self.rx.processed_end_offset += pending_len;
        self.rx.unprocessed_start_offset += pending_len + TAG_LEN;
        self.reset_if_empty();
        Ok(DecryptState::Success)
    }
    fn available(&self) -> usize {
        self.rx.unprocessed_end_offset - self.rx.unprocessed_start_offset
    }
    fn pending_length(&mut self) -> std::io::Result<Option<usize>> {
        if let Some(len) = self.rx.unprocessed_pending_len {
            return Ok(Some(len));
        }
        let data_length_len = 2 + TAG_LEN;
        if self.available() < data_length_len {
            return Ok(None);
        }
        let data_len_no_tag = self.open_length(data_length_len)?;
        self.validate_length(data_len_no_tag)?;

        self.rx.unprocessed_start_offset += data_length_len;
        // The length nonce has advanced. Retain the length until the payload fits.
        self.rx.unprocessed_pending_len = Some(data_len_no_tag);
        self.reset_if_empty();
        Ok(Some(data_len_no_tag))
    }

    fn validate_length(&self, data_len_no_tag: usize) -> std::io::Result<()> {
        // From https://shadowsocks.org/en/wiki/AEAD-Ciphers.html
        // "Payload length is a 2-byte big-endian unsigned integer capped at 0x3FFF.
        // The higher two bits are reserved and must be set to zero. Payload is
        // therefore limited to 16*1024 - 1 bytes."
        if data_len_no_tag > self.stream_type.max_payload_len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "data length larger than max allowed size",
            ));
        }
        Ok(())
    }
    fn open_length(&mut self, data_length_len: usize) -> std::io::Result<usize> {
        let start = self.rx.unprocessed_start_offset;
        self.opening_key
            .as_mut()
            .unwrap()
            .open_in_place(
                Aad::empty(),
                &mut self.rx.unprocessed_buf[start..start + data_length_len],
            )
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "open failed for length")
            })?;
        let bytes = &self.rx.unprocessed_buf[start..start + 2];
        Ok(u16::from_be_bytes(bytes.try_into().unwrap()) as usize)
    }
    fn open_payload(&mut self, pending_len: usize) -> std::io::Result<()> {
        let start = self.rx.unprocessed_start_offset;
        let out = self.rx.processed_end_offset;
        self.opening_key
            .as_mut()
            .unwrap()
            .open_in_place(
                Aad::empty(),
                &mut self.rx.unprocessed_buf[start..start + pending_len + TAG_LEN],
            )
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "open failed for data")
            })?;
        self.rx.processed_buf[out..out + pending_len]
            .copy_from_slice(&self.rx.unprocessed_buf[start..start + pending_len]);
        Ok(())
    }
    fn admit_salt(&mut self) -> std::io::Result<()> {
        if matches!(self.stream_type, ShadowsocksStreamType::Aead)
            && let Some(salt) = self.decrypt_iv.take()
            && let Some(checker) = &self.salt_checker
            && !checker.lock().insert_and_check(&salt)
        {
            return Err(std::io::Error::other(
                "salt replay or replay cache capacity exhausted",
            ));
        }
        Ok(())
    }
    fn reset_if_empty(&mut self) {
        if self.rx.unprocessed_start_offset == self.rx.unprocessed_end_offset {
            self.rx.unprocessed_start_offset = 0;
            self.rx.unprocessed_end_offset = 0;
        }
    }
    fn read_processed(&mut self, buf: &mut ReadBuf<'_>) {
        assert!(
            self.rx.processed_end_offset > 0,
            "called without any processed data"
        );

        let available_len = self.rx.processed_end_offset - self.rx.processed_start_offset;

        let unfilled_len = buf.remaining();

        let write_amount = std::cmp::min(unfilled_len, available_len);
        assert!(
            write_amount > 0,
            "no data to write (available_len = {available_len}, unfilled_len = {unfilled_len})",
        );
        let start = self.rx.processed_start_offset;
        buf.put_slice(&self.rx.processed_buf[start..start + write_amount]);
        self.advance_processed(write_amount);
    }
    fn advance_processed(&mut self, write_amount: usize) {
        let new_processed_start_offset = self.rx.processed_start_offset + write_amount;
        if new_processed_start_offset == self.rx.processed_end_offset {
            self.rx.processed_start_offset = 0;
            self.rx.processed_end_offset = 0;
        } else {
            self.rx.processed_start_offset = new_processed_start_offset;
        }
    }
    fn reset_unprocessed_buf_offset(&mut self) {
        assert!(
            self.rx.unprocessed_start_offset > 0
                && self.rx.unprocessed_end_offset > self.rx.unprocessed_start_offset
        );

        self.rx.unprocessed_buf.copy_within(
            self.rx.unprocessed_start_offset..self.rx.unprocessed_end_offset,
            0,
        );
        self.rx.unprocessed_end_offset -= self.rx.unprocessed_start_offset;
        self.rx.unprocessed_start_offset = 0;
    }

    fn read_header_len(&self) -> usize {
        match self.stream_type {
            ShadowsocksStreamType::Aead => self.salt_len,
            ShadowsocksStreamType::AEAD2022Server => {
                // Expect the encrypted client (request) header
                // salt (salt_len) + encrypted packet [type (1) + timestamp (8) + length (2)] + tag (TAG_LEN)
                self.salt_len + 11 + TAG_LEN
            }
            ShadowsocksStreamType::AEAD2022Client => {
                // Expect the server (response) header
                // salt (salt_len) + encrypted packet [type (1) + timestamp (8) + salt (salt_len) + length (2)] + tag (TAG_LEN)
                self.salt_len + 11 + self.salt_len + TAG_LEN
            }
        }
    }
    pub(super) fn process_read_header(&mut self) -> std::io::Result<()> {
        match self.stream_type {
            ShadowsocksStreamType::Aead => {
                if self.salt_checker.is_some() {
                    self.decrypt_iv = Some(self.rx.unprocessed_buf[..self.salt_len].into());
                }
                self.process_opening_key()?;
                self.rx.unprocessed_start_offset += self.salt_len;
            }
            ShadowsocksStreamType::AEAD2022Server => self.read_request()?,
            ShadowsocksStreamType::AEAD2022Client => self.read_response()?,
        }
        self.reset_if_empty();
        Ok(())
    }
    fn fixed_header(&mut self, len: usize, kind: u8, peer: &str) -> std::io::Result<()> {
        self.process_opening_key()?;
        let start = self.salt_len;
        self.opening_key
            .as_mut()
            .unwrap()
            .open_in_place(
                Aad::empty(),
                &mut self.rx.unprocessed_buf[start..start + len + TAG_LEN],
            )
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "open failed for fixed length request header",
                )
            })?;
        self.check_header(kind, peer)
    }

    fn check_header(&self, kind: u8, peer: &str) -> std::io::Result<()> {
        let actual = self.rx.unprocessed_buf[self.salt_len];
        if actual != kind {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid {peer} header type, got {actual}"),
            ));
        }
        self.validate_time_and_salt()
    }
    fn validate_time_and_salt(&self) -> std::io::Result<()> {
        let timestamp_bytes = &self.rx.unprocessed_buf[self.salt_len + 1..self.salt_len + 9];
        let timestamp_secs = u64::from_be_bytes(timestamp_bytes.try_into().unwrap());
        let current_time_secs = self.unix_seconds()?;
        validate_timestamp(timestamp_secs, current_time_secs)?;

        let decrypt_iv = &self.rx.unprocessed_buf[0..self.salt_len];
        if let Some(salt_checker) = &self.salt_checker
            && !salt_checker.lock().insert_and_check(decrypt_iv)
        {
            return Err(std::io::Error::other("got duplicate salt"));
        }
        Ok(())
    }
    fn read_request(&mut self) -> std::io::Result<()> {
        self.fixed_header(11, 0, "client")?;
        let decrypt_iv = &self.rx.unprocessed_buf[0..self.salt_len];
        // Needed for writing the response
        self.decrypt_iv = Some(decrypt_iv.to_vec().into_boxed_slice());

        let variable_header_len = ((self.rx.unprocessed_buf[self.salt_len + 9] as usize) << 8)
            | (self.rx.unprocessed_buf[self.salt_len + 10] as usize);

        self.rx.unprocessed_pending_len = Some(variable_header_len);

        self.rx.unprocessed_start_offset += self.salt_len + 11 + TAG_LEN;
        Ok(())
    }
    fn read_response(&mut self) -> std::io::Result<()> {
        self.fixed_header(11 + self.salt_len, 1, "server")?;
        let request_salt =
            &self.rx.unprocessed_buf[self.salt_len + 9..self.salt_len + 9 + self.salt_len];

        // Use constant-time comparison to prevent timing attacks
        if request_salt.ct_eq(&self.encrypt_iv[..]).unwrap_u8() == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "server returned request salt does not match",
            ));
        }

        let first_chunk_len =
            ((self.rx.unprocessed_buf[self.salt_len + 9 + self.salt_len] as usize) << 8)
                | (self.rx.unprocessed_buf[self.salt_len + 9 + self.salt_len + 1] as usize);

        self.rx.unprocessed_pending_len = Some(first_chunk_len);

        self.rx.unprocessed_start_offset = self.salt_len + 11 + self.salt_len + TAG_LEN;
        Ok(())
    }
    pub(super) fn poll_read_inner(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
        fill_buffer: bool,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();

        if this.is_initial_read && !this.is_eof {
            ready!(this.poll_header(cx))?;
            if this.is_eof {
                return Poll::Ready(Ok(()));
            }
        }
        loop {
            this.decrypt_available(fill_buffer)?;
            if this.rx.processed_end_offset > 0 {
                this.read_processed(buf);
                return Poll::Ready(Ok(()));
            }
            if this.is_eof {
                return Poll::Ready(Ok(()));
            }
            ready!(this.poll_more(cx))?;
        }
    }
    fn poll_header(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        loop {
            ready!(self.poll_more(cx))?;
            if self.is_eof {
                return Poll::Ready(Ok(()));
            }
            if self.rx.unprocessed_end_offset >= self.read_header_len() {
                break;
            }
        }
        self.process_read_header()?;
        self.is_initial_read = false;
        Poll::Ready(Ok(()))
    }
    fn poll_more(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let mut read_buf =
            ReadBuf::new(&mut self.rx.unprocessed_buf[self.rx.unprocessed_end_offset..]);
        ready!(Pin::new(&mut self.stream).poll_read(cx, &mut read_buf))?;
        let len = read_buf.filled().len();
        if len == 0 {
            self.is_eof = true;
        } else {
            self.rx.unprocessed_end_offset += len;
        }
        Poll::Ready(Ok(()))
    }
    fn decrypt_available(&mut self, fill_buffer: bool) -> std::io::Result<()> {
        if self.rx.unprocessed_end_offset > 0 {
            self.decrypt_frames(fill_buffer)?;
        }
        if self.rx.unprocessed_end_offset == self.rx.unprocessed_buf.len() {
            // if we got here, there's no data in processed buf, and we don't have
            // space in unprocessed buf to read more to decrypt.
            // since we know we have enough space for 1 full-sized packet,
            // this must be because start offset has moved forward too much.
            self.reset_unprocessed_buf_offset();
            assert!(self.rx.unprocessed_end_offset < self.rx.unprocessed_buf.len());
        }
        Ok(())
    }
    fn decrypt_frames(&mut self, fill_buffer: bool) -> std::io::Result<()> {
        loop {
            match self.try_decrypt()? {
                DecryptState::NeedData => {
                    break;
                }
                DecryptState::BufferFull => {
                    assert!(self.rx.processed_end_offset > 0);
                    break;
                }
                DecryptState::Success => {
                    if !fill_buffer && self.rx.processed_end_offset > 0 {
                        break;
                    }
                    continue;
                }
            }
        }
        Ok(())
    }
}
