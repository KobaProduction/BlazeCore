use super::*;

pub(super) async fn read_record(stream: &mut TcpStream, hello: &mut Vec<u8>) -> io::Result<()> {
    let mut record = [0; 5];
    stream.read_exact(&mut record).await?;
    let len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record[0] != 22 || len == 0 || len > 16384 || hello.len() + len > 65535 {
        return Err(invalid("invalid ClientHello TLS record"));
    }
    let start = hello.len();
    hello.resize(start + len, 0);
    stream.read_exact(&mut hello[start..]).await?;
    Ok(())
}

pub(super) fn hello_extension(mut wire: &[u8], expected: u16) -> io::Result<&[u8]> {
    take(&mut wire, 38)?;
    vector_u8(&mut wire)?;
    vector_u16(&mut wire)?;
    vector_u8(&mut wire)?;
    let mut extensions = vector_u16(&mut wire)?;
    while !extensions.is_empty() {
        let kind = read_u16(&mut extensions)?;
        let body = vector_u16(&mut extensions)?;
        if kind == expected {
            return Ok(body);
        }
    }
    Err(invalid("expected ClientHello extension"))
}

pub(super) async fn read_hello(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut hello = Vec::new();
    loop {
        read_record(stream, &mut hello).await?;
        if let [1, a, b, c, ..] = hello.as_slice() {
            let end = 4 + u32::from_be_bytes([0, *a, *b, *c]) as usize;
            if hello.len() >= end {
                hello.truncate(end);
                return Ok(hello);
            }
        } else if hello.len() >= 4 {
            return Err(invalid("expected a ClientHello handshake"));
        }
    }
}

#[derive(Default)]
pub(super) struct HelloShape {
    pub(super) ciphers: Vec<u16>,
    pub(super) extensions: Vec<u16>,
    pub(super) groups: Vec<u16>,
    pub(super) signatures: Vec<u16>,
    pub(super) versions: Vec<u16>,
    pub(super) key_shares: Vec<(u16, u16)>,
    pub(super) alpn: Vec<u8>,
    pub(super) padding: Option<usize>,
    pub(super) ech: bool,
}

impl HelloShape {
    pub(super) fn parse(mut wire: &[u8]) -> io::Result<Self> {
        take(&mut wire, 38)?;
        vector_u8(&mut wire)?;
        let ciphers = codes(vector_u16(&mut wire)?)?;
        vector_u8(&mut wire)?;
        let mut extensions = vector_u16(&mut wire)?;
        let mut shape = Self {
            ciphers,
            ..Self::default()
        };
        while !extensions.is_empty() {
            let kind = grease(read_u16(&mut extensions)?);
            shape.extension(kind, vector_u16(&mut extensions)?)?;
        }
        Ok(shape)
    }

    fn extension(&mut self, kind: u16, mut data: &[u8]) -> io::Result<()> {
        self.extensions.push(kind);
        match kind {
            10 => self.groups = codes(vector_u16(&mut data)?)?,
            13 => self.signatures = codes(vector_u16(&mut data)?)?,
            16 => self.alpn = vector_u16(&mut data)?.to_vec(),
            21 => {
                if data.iter().any(|&byte| byte != 0) {
                    return Err(invalid("nonzero TLS padding"));
                }
                self.padding = Some(data.len());
            }
            43 => self.versions = codes(vector_u8(&mut data)?)?,
            51 => self.key_shares = share_ids(vector_u16(&mut data)?)?,
            65037 => self.ech = true,
            _ => {}
        }
        Ok(())
    }

    pub(super) fn normalize_boring_padding(&mut self, handshake_len: usize) -> io::Result<()> {
        let unpadded = handshake_len - self.padding.map_or(0, |len| len + 4);
        let expected = (256..512)
            .contains(&unpadded)
            .then(|| (512 - unpadded).saturating_sub(4).max(1));
        if self.padding != expected {
            return Err(invalid(
                "Chrome 120 TLS padding does not match the unpadded length",
            ));
        }
        if self.padding.is_some() && self.extensions.pop() != Some(21) {
            return Err(invalid(
                "Chrome 120 TLS padding must be the final extension",
            ));
        }
        Ok(())
    }

    pub(super) fn differences(&self, other: &Self) -> Vec<&'static str> {
        let mut ours = self.extensions.clone();
        let mut theirs = other.extensions.clone();
        ours.sort_unstable();
        theirs.sort_unstable();
        [
            ("cipher suites", self.ciphers != other.ciphers),
            ("extension set", ours != theirs),
            ("supported groups", self.groups != other.groups),
            ("signature schemes", self.signatures != other.signatures),
            ("versions", self.versions != other.versions),
            ("key shares", self.key_shares != other.key_shares),
            ("ALPN", self.alpn != other.alpn),
        ]
        .into_iter()
        .filter_map(|(name, differs)| differs.then_some(name))
        .collect()
    }
}

fn share_ids(mut data: &[u8]) -> io::Result<Vec<(u16, u16)>> {
    let mut shares = Vec::new();
    while !data.is_empty() {
        let group = grease(read_u16(&mut data)?);
        let len = read_u16(&mut data)?;
        take(&mut data, len.into())?;
        shares.push((group, len));
    }
    Ok(shares)
}

fn codes(data: &[u8]) -> io::Result<Vec<u16>> {
    if !data.len().is_multiple_of(2) {
        return Err(invalid("odd length of TLS code list"));
    }
    Ok(data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|b| grease(u16::from_be_bytes([b[0], b[1]])))
        .collect())
}

fn grease(code: u16) -> u16 {
    if code & 0x0f0f == 0x0a0a && code >> 8 == code & 0xff {
        0x0a0a
    } else {
        code
    }
}

fn read_u16(data: &mut &[u8]) -> io::Result<u16> {
    let bytes = take(data, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn vector_u16<'a>(data: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let len = read_u16(data)?;
    take(data, len.into())
}

fn vector_u8<'a>(data: &mut &'a [u8]) -> io::Result<&'a [u8]> {
    let len = take(data, 1)?[0];
    take(data, len.into())
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> io::Result<&'a [u8]> {
    let (bytes, rest) = data
        .split_at_checked(n)
        .ok_or_else(|| invalid("truncated ClientHello"))?;
    *data = rest;
    Ok(bytes)
}

pub(super) fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
