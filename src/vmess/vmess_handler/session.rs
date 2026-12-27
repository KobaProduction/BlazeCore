//! Direction-specific stream keys and request header framing.
use super::*;
use crate::vmess::{sha2, typed::VmessReader};

type DataKeys = (
    OpeningKey<VmessNonceSequence>,
    SealingKey<VmessNonceSequence>,
);
pub(super) struct Traffic {
    keys: Option<DataKeys>,
    read: Option<VmessReader>,
    write: Option<VmessReader>,
}
struct Direction<'a> {
    iv: &'a [u8],
    key: &'a [u8],
}
impl Direction<'_> {
    fn unbound(&self, cipher: &DataCipher) -> UnboundKey {
        match cipher {
            DataCipher::Aes128Gcm => UnboundKey::new(&AES_128_GCM, self.key).unwrap(),
            DataCipher::Any | DataCipher::ChaCha20Poly1305 => {
                UnboundKey::new(&CHACHA20_POLY1305, &create_chacha_key(self.key)).unwrap()
            }
            DataCipher::None => unreachable!(),
        }
    }
    fn mask(&self) -> VmessReader {
        let mut hasher = Shake128::default();
        hasher.update(self.iv);
        hasher.finalize_xof()
    }
}
impl Traffic {
    fn response_info(request: &Direction<'_>, auth: u8) -> ReadHeaderInfo {
        ReadHeaderInfo {
            response_header_iv: digest(request.iv),
            response_header_key: digest(request.key),
            response_authentication_v: auth,
        }
    }
    pub(super) fn prepare(
        header: &[u8],
        cipher: &DataCipher,
        side: Side,
        mask: bool,
    ) -> (Self, ReadHeaderInfo) {
        let request = Direction {
            iv: &header[1..17],
            key: &header[17..33],
        };
        let info = Self::response_info(&request, header[33]);
        let response = Direction {
            iv: &info.response_header_iv,
            key: &info.response_header_key,
        };
        let (read, write) = match side {
            Side::Client => (response, request),
            Side::Server => (request, response),
        };
        let keys = data_keys(&read, &write, cipher);
        let read = mask.then(|| read.mask());
        let write = mask.then(|| write.mask());
        (Self { keys, read, write }, info)
    }
    pub(super) fn client(
        self,
        stream: Box<dyn AsyncStream>,
        command: u8,
        info: ReadHeaderInfo,
    ) -> VmessStream {
        VmessStream::new(
            stream,
            command == COMMAND_UDP,
            self.keys,
            self.read,
            self.write,
            false,
            None,
            Some(info),
        )
    }
    pub(super) fn server(
        self,
        stream: Box<dyn AsyncStream>,
        command: u8,
        padding: bool,
        prefix: BytesMut,
    ) -> VmessStream {
        VmessStream::new(
            stream,
            command == COMMAND_UDP,
            self.keys,
            self.read,
            self.write,
            padding,
            Some(prefix),
            None,
        )
    }
}
pub(super) enum Side {
    Client,
    Server,
}
fn data_keys(read: &Direction<'_>, write: &Direction<'_>, cipher: &DataCipher) -> Option<DataKeys> {
    if matches!(cipher, DataCipher::None) {
        return None;
    }
    let opening = OpeningKey::new(read.unbound(cipher), VmessNonceSequence::new(read.iv));
    let sealing = SealingKey::new(write.unbound(cipher), VmessNonceSequence::new(write.iv));
    Some((opening, sealing))
}
fn digest(data: &[u8]) -> [u8; 16] {
    sha2::compute_sha256(data)[..16].try_into().unwrap()
}

pub(super) struct RequestHeader {
    pub(super) instruction: [u8; 16],
    pub(super) auth_id: [u8; 16],
    pub(super) nonce: [u8; 8],
}
pub(super) enum Part {
    Length,
    Content,
}
impl RequestHeader {
    fn material(&self, part: Part) -> (UnboundKey, SingleUseNonce) {
        let (key, iv): (&[u8], &[u8]) = match part {
            Part::Length => (
                b"VMess Header AEAD Key_Length",
                b"VMess Header AEAD Nonce_Length",
            ),
            Part::Content => (b"VMess Header AEAD Key", b"VMess Header AEAD Nonce"),
        };
        let derive =
            |label: &[u8]| sha2::kdf(&self.instruction, &[label, &self.auth_id, &self.nonce]);
        let key = UnboundKey::new(&AES_128_GCM, &derive(key)[..16]).unwrap();
        (key, SingleUseNonce::new(&derive(iv)[..12]))
    }
    pub(super) fn open(
        &self,
        part: Part,
        buf: &mut [u8],
        error: &'static str,
    ) -> std::io::Result<()> {
        let (key, nonce) = self.material(part);
        OpeningKey::new(key, nonce)
            .open_in_place(Aad::from(&self.auth_id), buf)
            .map_err(|_| std::io::Error::other(error))?;
        Ok(())
    }
    pub(super) fn seal(&self, part: Part, buf: &mut [u8]) {
        let (key, nonce) = self.material(part);
        let (data, tag_buf) = buf.split_at_mut(buf.len() - TAG_LEN);
        let tag = SealingKey::new(key, nonce)
            .seal_in_place_separate_tag(Aad::from(&self.auth_id), data)
            .unwrap();
        tag_buf.copy_from_slice(tag.as_ref());
    }
}
