//! VMess TCP and fixed-target UDP share the authenticated request format.
use super::session::{Part, RequestHeader, Side, Traffic};
use super::*;

#[async_trait]
impl TcpClientHandler for VmessTcpClientHandler {
    async fn setup_client_tcp_stream(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        let stream = self
            .connect(client_stream, remote_location.into_location(), COMMAND_TCP)
            .await?;
        Ok(TcpClientSetupResult {
            client_stream: Box::new(stream),
            early_data: None,
        })
    }
    fn supports_udp_over_tcp(&self) -> bool {
        self.udp_enabled // VMess supports UDP-over-TCP tunneling when enabled
    }

    async fn setup_client_udp_bidirectional(
        &self,
        client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        // VMess single-target UDP mode: Send VMess header with COMMAND_UDP (2)
        // and destination address. Uses VmessStream with is_udp=true.
        let stream = self
            .connect(client_stream, target.into_location(), COMMAND_UDP)
            .await?;
        Ok(Box::new(stream))
    }
}
impl VmessTcpClientHandler {
    async fn connect(
        &self,
        mut stream: Box<dyn AsyncStream>,
        remote: NetLocation,
        command: u8,
    ) -> std::io::Result<VmessStream> {
        let cert_hash = self.auth_id()?;
        // max length of encrypted header:
        // 41 (instructions up to addr type) + 256 (max domain name length 255 + 1 length byte) +
        // 15 (max margin length, 4 bits) + 4 (fnv1a hash) = 316 + TAG_LEN
        let mut header_bytes = [0u8; 316 + TAG_LEN];

        header_bytes[0] = 1;

        // this fills:
        // - data encryption iv (16 bytes)
        // - data encryption key (16 bytes)
        // - response authentication v (1 byte)
        rand::rng().fill_bytes(&mut header_bytes[1..34]);
        let (traffic, info) =
            Traffic::prepare(&header_bytes, &self.data_cipher, Side::Client, true);
        let end = self.command(&mut header_bytes, command, remote)?;
        let request = self.request(cert_hash, &mut header_bytes, end);
        write_all(&mut stream, &request).await?;
        stream.flush().await?;
        Ok(traffic.client(stream, command, info))
    }
    fn auth_id(&self) -> std::io::Result<[u8; 16]> {
        // AEAD allows 120 second delta from the current time.
        // See authid.go in v2ray-core.
        let time_secs = random_auth_id_timestamp(&self.clock)?;
        let mut aead_bytes = [0u8; 16];
        let time_bytes = time_secs.to_be_bytes();
        aead_bytes[0..8].copy_from_slice(&time_bytes);
        rand::rng().fill_bytes(&mut aead_bytes[8..12]);
        let checksum_value = crate::vmess::crc32::crc32c(&aead_bytes[0..12]);
        let checksum = checksum_value.to_be_bytes();
        aead_bytes[12..16].copy_from_slice(&checksum);
        self.aead_encrypting_key
            .less_safe_encrypt(&mut aead_bytes, EncryptionContext::None)
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "AEAD auth ID encryption failed",
                )
            })?;
        Ok(aead_bytes)
    }
    fn command(
        &self,
        header_bytes: &mut [u8],
        command: u8,
        remote_location: NetLocation,
    ) -> std::io::Result<usize> {
        let encryption_method = match self.data_cipher {
            DataCipher::Aes128Gcm => 3,
            DataCipher::ChaCha20Poly1305 | DataCipher::Any => 4,
            DataCipher::None => 5,
        };
        // Set options: standard format data stream and metadata obfuscation
        header_bytes[34] = 0x01 | 0x04;

        // Margin length (4 bits) + encryption method
        let margin_len: u8 = rand::random::<u8>() & 0xf;
        header_bytes[35] = (margin_len << 4) | encryption_method;

        // Reserved byte
        header_bytes[36] = 0;
        header_bytes[37] = command;
        let cursor = destination(header_bytes, remote_location)?;
        Ok(finish(header_bytes, cursor, margin_len))
    }
    fn request(&self, cert_hash: [u8; 16], header_bytes: &mut [u8], cursor: usize) -> Vec<u8> {
        let mut encrypted_payload_length = [0u8; 18];
        let mut nonce = [0u8; 8];
        rand::rng().fill_bytes(&mut nonce);
        let header = RequestHeader {
            instruction: self.instruction_key,
            auth_id: cert_hash,
            nonce,
        };
        encrypted_payload_length[..2].copy_from_slice(&(cursor as u16).to_be_bytes());
        header.seal(Part::Length, &mut encrypted_payload_length);
        let cursor = cursor + TAG_LEN;
        header.seal(Part::Content, &mut header_bytes[..cursor]);
        packet(header, encrypted_payload_length, &header_bytes[..cursor])
    }
}

fn packet(header: RequestHeader, length: [u8; 18], data: &[u8]) -> Vec<u8> {
    // Build complete AEAD request in a single buffer to avoid multiple writes as some
    // servers expect to read the entire header in one shot
    let total_len = 16 + 18 + 8 + data.len();
    let mut complete_request = Vec::with_capacity(total_len);
    complete_request.extend_from_slice(&header.auth_id);
    complete_request.extend_from_slice(&length);
    complete_request.extend_from_slice(&header.nonce);
    complete_request.extend_from_slice(data);
    complete_request
}
fn destination(header_bytes: &mut [u8], remote_location: NetLocation) -> std::io::Result<usize> {
    let (remote_address, remote_port) = remote_location.unwrap_components();

    header_bytes[38] = (remote_port >> 8) as u8;
    header_bytes[39] = (remote_port & 0xff) as u8;
    Ok(match remote_address {
        Address::Ipv4(v4addr) => {
            header_bytes[40] = 1;
            header_bytes[41..45].copy_from_slice(&v4addr.octets());
            45
        }
        Address::Ipv6(v6addr) => {
            header_bytes[40] = 3;
            header_bytes[41..57].copy_from_slice(&v6addr.octets());
            57
        }
        Address::Hostname(hostname) => hostname_field(header_bytes, &hostname)?,
    })
}
fn hostname_field(header_bytes: &mut [u8], hostname: &str) -> std::io::Result<usize> {
    if hostname.len() > 255 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Hostname is too long: {hostname}"),
        ));
    }
    header_bytes[40] = 2;
    header_bytes[41] = hostname.len() as u8;
    header_bytes[42..42 + hostname.len()].copy_from_slice(hostname.as_bytes());
    Ok(42 + hostname.len())
}
fn finish(header_bytes: &mut [u8], mut cursor: usize, margin_len: u8) -> usize {
    if margin_len > 0 {
        rand::rng().fill_bytes(&mut header_bytes[cursor..cursor + margin_len as usize]);
        cursor += margin_len as usize;
    }

    let mut fnv_hasher = Fnv1aHasher::new();
    fnv_hasher.write(&header_bytes[0..cursor]);
    let check_bytes = fnv_hasher.finish().to_be_bytes();
    header_bytes[cursor..cursor + 4].copy_from_slice(&check_bytes);
    cursor + 4
}
