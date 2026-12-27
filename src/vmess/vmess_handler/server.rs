//! Open authenticated VMess headers and dispatch accepted streams.
use super::session::{Part, RequestHeader, Side, Traffic};
use super::*;
use std::io;

async fn open_request_header(
    mut server_stream: Box<dyn AsyncStream>,
    stream_reader: &mut StreamReader,
    cert_hash: [u8; 16],
    instruction_key: [u8; 16],
) -> std::io::Result<AeadHeaderReader> {
    let (encrypted_payload_length, nonce) = read_prefix(stream_reader, &mut server_stream).await?;
    let header = RequestHeader {
        instruction: instruction_key,
        auth_id: cert_hash,
        nonce,
    };
    let decrypted_header = read_header(
        header,
        encrypted_payload_length,
        &mut server_stream,
        stream_reader,
    )
    .await?;
    Ok(AeadHeaderReader {
        server_stream,
        decrypted_header,
        cursor: 0,
    })
}

async fn read_prefix(
    stream_reader: &mut StreamReader,
    server_stream: &mut Box<dyn AsyncStream>,
) -> io::Result<([u8; 18], [u8; 8])> {
    let mut encrypted_payload_length = [0u8; 18];
    stream_reader
        .read_slice_into(server_stream, &mut encrypted_payload_length)
        .await?;

    let mut nonce = [0u8; 8];
    stream_reader
        .read_slice_into(server_stream, &mut nonce)
        .await?;
    Ok((encrypted_payload_length, nonce))
}
async fn read_header(
    header: RequestHeader,
    mut length: [u8; 18],
    stream: &mut Box<dyn AsyncStream>,
    reader: &mut StreamReader,
) -> io::Result<Vec<u8>> {
    header.open(
        Part::Length,
        &mut length,
        "failed to open encrypted header length",
    )?;
    let len = u16::from_be_bytes([length[0], length[1]]) as usize;
    let mut data = allocate_vec(len + TAG_LEN);
    reader.read_slice_into(stream, &mut data).await?;
    header.open(Part::Content, &mut data, "failed to open encrypted header")?;
    data.truncate(len);
    Ok(data)
}
impl AeadHeaderReader {
    fn request(&mut self) -> io::Result<([u8; 38], NetLocation)> {
        let mut fnv_hasher = Fnv1aHasher::new();

        // Read fixed 38-byte header first
        let mut fixed_header = [0u8; 38];
        self.read_slice_into(&mut fixed_header)?;
        fnv_hasher.write(&fixed_header);

        if fixed_header[0] != 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Invalid version {}", fixed_header[0]),
            ));
        }

        let command = fixed_header[37];

        log::info!("VMess command: {}", command);
        let destination = self.destination(command, &mut fnv_hasher)?;
        self.verify(fixed_header[35] >> 4, command, fnv_hasher)?;
        Ok((fixed_header, destination))
    }
    fn destination(
        &mut self,
        command: u8,
        fnv_hasher: &mut Fnv1aHasher,
    ) -> io::Result<NetLocation> {
        if command == COMMAND_MUX {
            // Use a placeholder address for XUDP - actual destinations come from XUDP frames
            log::info!(
                "VMess MUX/XUDP: No destination in VMess header (destinations come in XUDP frames)"
            );
            return Ok(NetLocation::new(
                Address::Ipv4(Ipv4Addr::new(0, 0, 0, 0)),
                0,
            ));
        }
        let [a, b, kind] = self.field::<3>(fnv_hasher)?;
        let port = u16::from_be_bytes([a, b]);
        let address = match kind {
            1 => Address::Ipv4(Ipv4Addr::from(self.field::<4>(fnv_hasher)?)),
            2 => self.domain(fnv_hasher)?,
            3 => Address::Ipv6(Ipv6Addr::from(self.field::<16>(fnv_hasher)?)),
            invalid_type => return Err(invalid(format!("Invalid address type: {invalid_type}"))),
        };
        Ok(NetLocation::new(address, port))
    }
    fn field<const N: usize>(&mut self, fnv: &mut Fnv1aHasher) -> io::Result<[u8; N]> {
        let mut field = [0; N];
        self.read_slice_into(&mut field)?;
        fnv.write(&field);
        Ok(field)
    }
    fn domain(&mut self, fnv_hasher: &mut Fnv1aHasher) -> io::Result<Address> {
        let domain_name_len = self.field::<1>(fnv_hasher)?;
        let mut domain_name_bytes = allocate_vec(domain_name_len[0] as usize);
        self.read_slice_into(&mut domain_name_bytes)?;
        fnv_hasher.write(&domain_name_bytes);
        let address_str = std::str::from_utf8(&domain_name_bytes)
            .map_err(|e| invalid(format!("Failed to decode address: {e}")))?;
        // Although this is supposed to be a hostname, some clients will pass
        // ipv4 and ipv6 addresses as well, so parse it rather than directly
        // using Address:Hostname enum.
        crate::address::parse_address(address_str)
    }
    fn verify(
        &mut self,
        margin_len: u8,
        command: u8,
        mut fnv_hasher: Fnv1aHasher,
    ) -> io::Result<()> {
        log::debug!("VMess margin_len: {}, command: {}", margin_len, command);
        if margin_len > 0 {
            let mut margin_bytes = allocate_vec(margin_len as usize).into_boxed_slice();
            self.read_slice_into(&mut margin_bytes)?;
            fnv_hasher.write(&margin_bytes);
        }

        let mut check_bytes = [0u8; 4];
        self.read_slice_into(&mut check_bytes)?;

        let expected_check_value = u32::from_be_bytes(check_bytes[0..4].try_into().unwrap());
        let actual_check_value = fnv_hasher.finish();
        if expected_check_value != actual_check_value {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Bad VMess header checksum",
            ));
        }
        Ok(())
    }
}
fn invalid(reason: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason.into())
}
fn options(option: u8) -> io::Result<(bool, bool)> {
    if option & 1 != 1 {
        return Err(invalid("Standard format data stream was not requested"));
    }
    if option & 0x10 == 0x10 {
        return Err(invalid("Auth length option is not supported"));
    }
    let mask = option & 0x04 == 0x04;
    let padding = option & 0x08 == 0x08;
    if padding && !mask {
        return Err(invalid(
            "Global padding cannot be enabled without chunk masking",
        ));
    }
    Ok((mask, padding))
}
fn cipher(code: u8) -> io::Result<DataCipher> {
    match code & 15 {
        1 => Err(invalid("Unsupported aes-128-cfb data cipher requested")),
        3 => Ok(DataCipher::Aes128Gcm),
        4 => Ok(DataCipher::ChaCha20Poly1305),
        5 => Ok(DataCipher::None),
        value => Err(invalid(format!("Unknown requested cipher: {value}"))),
    }
}
// Queue the response header until the first write to keep Surge handshakes compatible.
fn response(info: ReadHeaderInfo) -> BytesMut {
    let mut bytes = [0u8; 2 + TAG_LEN + 4 + TAG_LEN];
    bytes[1] = 4;
    bytes[2 + TAG_LEN] = info.response_authentication_v;
    seal(
        &info,
        b"AEAD Resp Header Len Key",
        b"AEAD Resp Header Len IV",
        &mut bytes[..2 + TAG_LEN],
    );
    seal(
        &info,
        b"AEAD Resp Header Key",
        b"AEAD Resp Header IV",
        &mut bytes[2 + TAG_LEN..],
    );
    BytesMut::from(&bytes[..])
}
fn seal(info: &ReadHeaderInfo, key_label: &[u8], iv_label: &[u8], output: &mut [u8]) {
    let key = crate::vmess::sha2::kdf(&info.response_header_key, &[key_label]);
    let iv = crate::vmess::sha2::kdf(&info.response_header_iv, &[iv_label]);
    let unbound = UnboundKey::new(&AES_128_GCM, &key[..16]).unwrap();
    let mut sealing = SealingKey::new(unbound, SingleUseNonce::new(&iv[..12]));
    let (data, tag_buf) = output.split_at_mut(output.len() - TAG_LEN);
    let tag = sealing
        .seal_in_place_separate_tag(Aad::empty(), data)
        .unwrap();
    tag_buf.copy_from_slice(tag.as_ref());
}
impl VmessTcpServerHandler {
    pub(super) async fn server_request(
        &self,
        server_stream: Box<dyn AsyncStream>,
        mut stream_reader: StreamReader,
        cert_hash: [u8; 16],
        instruction_key: [u8; 16],
    ) -> std::io::Result<TcpServerSetupResult> {
        let mut header_reader = open_request_header(
            server_stream,
            &mut stream_reader,
            cert_hash,
            instruction_key,
        )
        .await?;
        let (fixed, location) = header_reader.request()?;
        let stream = self.stream(
            header_reader.into_stream(),
            &fixed,
            stream_reader.unparsed_data(),
        )?;
        Ok(self.dispatch(stream, fixed[37], location))
    }
    fn stream(
        &self,
        stream: Box<dyn AsyncStream>,
        fixed: &[u8; 38],
        data: &[u8],
    ) -> io::Result<VmessStream> {
        let (mask, padding) = options(fixed[34])?;
        let requested_data_cipher = cipher(fixed[35])?;
        self.check_cipher(requested_data_cipher.clone())?;
        let (traffic, info) = Traffic::prepare(fixed, &requested_data_cipher, Side::Server, mask);
        let prefix = response(info);
        self.check_command(fixed[37])?;
        let mut stream = traffic.server(stream, fixed[37], padding, prefix);
        if !data.is_empty() {
            stream.feed_initial_read_data(data)?;
        }
        Ok(stream)
    }
    fn check_cipher(&self, requested_data_cipher: DataCipher) -> io::Result<()> {
        if self.data_cipher != DataCipher::Any && requested_data_cipher != self.data_cipher {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "Server only allows {:?} but client requested {:?}",
                    self.data_cipher, requested_data_cipher
                ),
            ));
        }
        Ok(())
    }
    fn check_command(&self, command: u8) -> io::Result<()> {
        match command {
            COMMAND_UDP if !self.udp_enabled => Err(invalid("UDP not enabled")),
            COMMAND_MUX if !self.udp_enabled => Err(invalid("MUX/XUDP requires UDP to be enabled")),
            COMMAND_TCP | COMMAND_UDP | COMMAND_MUX => Ok(()),
            unknown_protocol_type => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Unknown requested protocol: {unknown_protocol_type}"),
            )),
        }
    }
    fn dispatch(
        &self,
        stream: VmessStream,
        command: u8,
        remote_location: NetLocation,
    ) -> TcpServerSetupResult {
        match command {
            COMMAND_TCP => self.tcp(stream, remote_location),
            COMMAND_UDP => TcpServerSetupResult::FixedUdp {
                remote_location,
                stream: Box::new(stream),
                need_initial_flush: false,
                ingress: self.fixed_udp.clone(),
            },
            COMMAND_MUX => self.xudp(stream),
            _ => unreachable!(),
        }
    }
    fn tcp(&self, vmess_stream: VmessStream, remote_location: NetLocation) -> TcpServerSetupResult {
        if let Address::Hostname(host) = remote_location.address()
            && host == MUX_DESTINATION_HOST
            && remote_location.port() == MUX_DESTINATION_PORT
        {
            return self.mux(vmess_stream);
        }
        let server_stream = Box::new(vmess_stream);

        TcpServerSetupResult::TcpForward {
            remote_location,
            stream: server_stream,
            // Wait until there is data to send the response header.
            need_initial_flush: false,
            connection_success_response: None,
            connection_failure_response: None,
            initial_remote_data: None,
            ingress: (self.proxy_selector.clone()).into(),
        }
    }
    fn mux(&self, vmess_stream: VmessStream) -> TcpServerSetupResult {
        let proxy_selector = self.proxy_selector.clone();
        let resolver = self.resolver.clone();
        let udp_enabled = self.udp_enabled;
        let resources = self.resources.clone();

        TcpServerSetupResult::Session(Box::pin(async move {
            if let Err(e) = handle_h2mux_session(
                crate::prepend_stream::PrependStream::new(Box::new(vmess_stream), None), // initial data already fed to vmess_stream
                udp_enabled,
                proxy_selector,
                resolver,
                &resources,
            )
            .await
            {
                log::debug!("VMess h2mux session ended: {}", e);
            }
        }))
    }
    fn xudp(&self, vmess_stream: VmessStream) -> TcpServerSetupResult {
        // Wrap VmessStream with XudpMessageStream for session multiplexing
        let xudp_stream = XudpMessageStream::new(Box::new(vmess_stream))
            .with_legacy_resolution(self.legacy_xudp_resolver.clone());

        // No unparsed data to feed since VmessStream already consumed it
        // (XUDP framing starts after VMess header)

        TcpServerSetupResult::SessionBasedUdp {
            stream: Box::new(xudp_stream),
            need_initial_flush: false,
            ingress: self.session_udp.clone(),
        }
    }
}
