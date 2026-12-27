use super::*;
pub(crate) const BODY_SAMPLE_LIMIT: usize = 4096;

/// One inclusive byte range for a manual HTTP GET probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HttpByteRange {
    start: u64,
    end: u64,
}

impl HttpByteRange {
    /// Validate an inclusive range containing between 1 and 4096 bytes.
    pub fn new(start: u64, end: u64) -> io::Result<Self> {
        if end
            .checked_sub(start)
            .is_some_and(|span| span < BODY_SAMPLE_LIMIT as u64)
        {
            Ok(Self { start, end })
        } else {
            Err(invalid_range())
        }
    }

    pub fn byte_count(self) -> usize {
        (self.end - self.start) as usize + 1
    }

    fn matches_content_range(self, value: &str) -> Option<()> {
        let (unit, range_and_total) = value.split_once(' ')?;
        let (bounds, total) = range_and_total.split_once('/')?;
        if !unit.eq_ignore_ascii_case("bytes") || bounds.parse::<Self>().ok()? != self {
            return None;
        }
        (total == "*" || parse_decimal(total).is_some_and(|total| total > self.end)).then_some(())
    }
}

impl FromStr for HttpByteRange {
    type Err = io::Error;

    fn from_str(value: &str) -> io::Result<Self> {
        let (start, end) = value.split_once('-').ok_or_else(invalid_range)?;
        Self::new(
            parse_decimal(start).ok_or_else(invalid_range)?,
            parse_decimal(end).ok_or_else(invalid_range)?,
        )
    }
}

fn parse_decimal(value: &str) -> Option<u64> {
    if value.bytes().all(|byte| byte.is_ascii_digit()) {
        value.parse().ok()
    } else {
        None
    }
}

fn invalid_range() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "expected an inclusive start-end HTTP byte range of 1 to 4096 bytes",
    )
}

#[derive(Clone, Copy)]
pub(crate) enum BodySampling<'a> {
    Head,
    GetHeaders,
    FirstChunk,
    Prefix(&'a [u8]),
    Range {
        range: HttpByteRange,
        prefix: Option<&'a [u8]>,
    },
}

impl<'a> BodySampling<'a> {
    pub(crate) fn method(self) -> http::Method {
        match self {
            Self::Head => http::Method::HEAD,
            Self::GetHeaders | Self::FirstChunk | Self::Prefix(_) | Self::Range { .. } => {
                http::Method::GET
            }
        }
    }

    pub(crate) fn request_headers(self, request: http::request::Builder) -> http::request::Builder {
        match self {
            Self::Range { range, .. } => request.header(
                http::header::RANGE,
                format!("bytes={}-{}", range.start, range.end),
            ),
            _ => request,
        }
    }

    pub(crate) fn validate_response(
        self,
        status: http::StatusCode,
        headers: &http::HeaderMap,
    ) -> io::Result<()> {
        let Self::Range { range, .. } = self else {
            return Ok(());
        };
        if status != http::StatusCode::PARTIAL_CONTENT {
            return Err(RangeMismatch::error(
                "HTTP range response requires status 206",
            ));
        }
        if !range.matches_response(headers) {
            return Err(RangeMismatch::error(
                "HTTP Content-Range did not match the requested range",
            ));
        }
        if !matches_range_content_length(headers, range.byte_count()) {
            return Err(RangeMismatch::error(
                "HTTP Content-Length did not match the requested range",
            ));
        }
        Ok(())
    }

    pub(crate) fn sampler(self) -> Option<BodySampler<'a>> {
        let (remaining_prefix, range_length) = match self {
            Self::Head | Self::GetHeaders => return None,
            Self::FirstChunk => (None, None),
            Self::Prefix(prefix) => (Some(prefix), None),
            Self::Range { range, prefix } => (prefix, Some(range.byte_count())),
        };
        Some(BodySampler {
            remaining_prefix,
            verified: 0,
            range_length,
            received: 0,
        })
    }
}

fn matches_range_content_length(headers: &http::HeaderMap, byte_count: usize) -> bool {
    headers
        .get_all(http::header::CONTENT_LENGTH)
        .iter()
        .all(|value| {
            value.to_str().is_ok_and(|value| {
                value
                    .split(',')
                    .all(|length| parse_decimal(length.trim_ascii()) == Some(byte_count as u64))
            })
        })
}

pub(crate) struct BodySampler<'a> {
    remaining_prefix: Option<&'a [u8]>,
    verified: usize,
    range_length: Option<usize>,
    received: usize,
}

impl BodySampler<'_> {
    pub(crate) fn observe(&mut self, mut data: impl Buf) -> io::Result<Option<usize>> {
        self.receive(data.remaining())?;
        let Some(mut prefix) = self.remaining_prefix else {
            let count = data.remaining().min(BODY_SAMPLE_LIMIT);
            return Ok((self.range_length.is_none() && count != 0).then_some(count));
        };
        while !prefix.is_empty() && data.has_remaining() {
            let chunk = data.chunk();
            let count = prefix.len().min(chunk.len());
            if prefix[..count] != chunk[..count] {
                return Err(BodyPrefixMismatch::error());
            }
            self.verified += count;
            prefix = &prefix[count..];
            data.advance(count);
        }
        self.remaining_prefix = Some(prefix);
        Ok((self.range_length.is_none() && prefix.is_empty()).then_some(self.verified))
    }
    fn receive(&mut self, bytes: usize) -> io::Result<()> {
        if let Some(length) = self.range_length {
            if bytes > length - self.received {
                return Err(range_length_mismatch());
            }
            self.received += bytes;
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> io::Result<usize> {
        if self
            .range_length
            .is_some_and(|length| self.received != length)
        {
            return Err(range_length_mismatch());
        }
        if self
            .remaining_prefix
            .is_some_and(|prefix| !prefix.is_empty())
        {
            Err(BodyPrefixMismatch::error())
        } else {
            Ok(self.range_length.unwrap_or(self.verified))
        }
    }
}

#[derive(Debug)]
pub(crate) struct RangeMismatch(&'static str);

impl RangeMismatch {
    fn error(description: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, Self(description))
    }
}

impl std::fmt::Display for RangeMismatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for RangeMismatch {}

fn range_length_mismatch() -> io::Error {
    RangeMismatch::error("HTTP response body length did not match the requested range")
}

#[derive(Debug)]
pub(crate) struct BodyPrefixMismatch;

impl BodyPrefixMismatch {
    fn error() -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, Self)
    }
}

impl std::fmt::Display for BodyPrefixMismatch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("HTTP response body did not match the expected prefix")
    }
}

impl std::error::Error for BodyPrefixMismatch {}

impl HttpByteRange {
    fn matches_response(self, headers: &http::HeaderMap) -> bool {
        let fields = headers.get_all(http::header::CONTENT_RANGE);
        let mut values = fields.iter();
        let valid = values
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| self.matches_content_range(value))
            .is_some();
        valid && values.next().is_none() && !multipart(headers)
    }
}
fn multipart(headers: &http::HeaderMap) -> bool {
    headers
        .get_all(http::header::CONTENT_TYPE)
        .iter()
        .any(|value| {
            value.to_str().is_ok_and(|value| {
                let media_type = value.split(';').next().unwrap_or_default();
                media_type
                    .trim()
                    .eq_ignore_ascii_case("multipart/byteranges")
            })
        })
}
