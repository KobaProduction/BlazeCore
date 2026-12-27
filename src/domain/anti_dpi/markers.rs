use core::num::NonZeroU8;
use core::ops::Range;

/// A reference point in a validated HTTP request head or TLS ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostnameSplitPoint {
    Start,
    Middle,
    End,
    DnsLabel(DnsLabelBoundary, DnsLabelIndex),
    SniExtensionDataStart,
    TlsClientHelloStart,
    TlsClientHelloEnd,
    TlsCipherSuitesStart,
    TlsExtensionsStart,
    TlsExtensionStart(u16),
    HttpMethodEnd,
    HttpRequestTargetStart,
    HttpRequestTargetEnd,
    HttpHostHeaderStart,
}

/// A DNS label numbered from the right, with the rightmost label numbered one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsLabelIndex(NonZeroU8);

impl DnsLabelIndex {
    pub const MIN: u8 = 1;
    pub const MAX: u8 = 127;

    pub fn new(index: u8) -> Option<Self> {
        NonZeroU8::new(index)
            .filter(|index| index.get() <= Self::MAX)
            .map(Self)
    }

    pub fn get(self) -> u8 {
        self.0.get()
    }

    /// Returns byte offsets within an already validated DNS hostname.
    pub fn range(self, hostname: &[u8]) -> Option<Range<usize>> {
        let name = hostname.strip_suffix(b".").unwrap_or(hostname);
        if name.is_empty()
            || name.len() > 253
            || name.first() == Some(&b'.')
            || name.last() == Some(&b'.')
            || name.windows(2).any(|pair| pair == b"..")
        {
            return None;
        }
        let mut end = name.len();
        for (index, label) in name.rsplit(|&byte| byte == b'.').enumerate() {
            let start = end - label.len();
            if index + 1 == usize::from(self.get()) {
                return Some(start..end);
            }
            end = start.checked_sub(1)?;
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsLabelBoundary {
    Start,
    Middle,
    End,
}

impl DnsLabelBoundary {
    pub const PREFIXES: [&'static str; 3] =
        ["dns_label_start:", "dns_label_middle:", "dns_label_end:"];

    fn anchor(self, label: Range<usize>) -> usize {
        match self {
            Self::Start => label.start,
            Self::Middle => label.start + ((label.end - label.start) / 2).max(1),
            Self::End => label.end,
        }
    }
}

/// A fixed split-marker name accepted by the configuration codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamedSplitMarker {
    pub name: &'static str,
    pub point: HostnameSplitPoint,
}

impl NamedSplitMarker {
    const fn new(name: &'static str, point: HostnameSplitPoint) -> Self {
        Self { name, point }
    }
}

/// Logical handshake offsets for the start of validated ClientHello fields.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TlsHelloFields {
    pub cipher_suites_start: Option<usize>,
    pub extensions_start: Option<usize>,
}

impl HostnameSplitPoint {
    pub const NAMED: &'static [NamedSplitMarker] = &[
        NamedSplitMarker::new("start", Self::Start),
        NamedSplitMarker::new("middle", Self::Middle),
        NamedSplitMarker::new("end", Self::End),
        NamedSplitMarker::new("sni_extension_data_start", Self::SniExtensionDataStart),
        NamedSplitMarker::new("tls_client_hello_start", Self::TlsClientHelloStart),
        NamedSplitMarker::new("tls_client_hello_end", Self::TlsClientHelloEnd),
        NamedSplitMarker::new("tls_cipher_suites_start", Self::TlsCipherSuitesStart),
        NamedSplitMarker::new("tls_extensions_start", Self::TlsExtensionsStart),
        NamedSplitMarker::new("http_method_end", Self::HttpMethodEnd),
        NamedSplitMarker::new("http_request_target_start", Self::HttpRequestTargetStart),
        NamedSplitMarker::new("http_request_target_end", Self::HttpRequestTargetEnd),
        NamedSplitMarker::new("http_host_header_start", Self::HttpHostHeaderStart),
    ];

    pub const fn is_http_only(self) -> bool {
        matches!(
            self,
            Self::HttpMethodEnd
                | Self::HttpRequestTargetStart
                | Self::HttpRequestTargetEnd
                | Self::HttpHostHeaderStart
        )
    }

    fn anchor(self, range: Range<usize>, sni_extension_data_start: Option<usize>) -> Option<usize> {
        if range.is_empty() {
            return None;
        }
        match self {
            Self::Start => Some(range.start),
            Self::Middle => Some(range.start.midpoint(range.end)),
            Self::End => Some(range.end),
            Self::SniExtensionDataStart => sni_extension_data_start,
            Self::HttpMethodEnd
            | Self::HttpRequestTargetStart
            | Self::HttpRequestTargetEnd
            | Self::HttpHostHeaderStart
            | Self::TlsClientHelloStart
            | Self::TlsClientHelloEnd
            | Self::TlsCipherSuitesStart
            | Self::TlsExtensionsStart
            | Self::TlsExtensionStart(_)
            | Self::DnsLabel(_, _) => None,
        }
    }
}

/// A reference point with a signed byte displacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostnameMarker {
    pub(super) point: HostnameSplitPoint,
    delta: i32,
}

impl HostnameMarker {
    pub const fn new(point: HostnameSplitPoint, delta: i32) -> Self {
        Self { point, delta }
    }

    pub fn is_http_only(self) -> bool {
        self.point.is_http_only()
    }

    pub(super) fn is_client_hello_boundary(self) -> bool {
        matches!(
            self.point,
            HostnameSplitPoint::TlsClientHelloStart | HostnameSplitPoint::TlsClientHelloEnd
        )
    }

    pub(super) fn needs_sni_fields(self) -> bool {
        matches!(
            self.point,
            HostnameSplitPoint::Start
                | HostnameSplitPoint::Middle
                | HostnameSplitPoint::End
                | HostnameSplitPoint::SniExtensionDataStart
                | HostnameSplitPoint::DnsLabel(_, _)
        )
    }

    pub(super) fn needs_client_hello_fields(self) -> bool {
        matches!(
            self.point,
            HostnameSplitPoint::TlsCipherSuitesStart
                | HostnameSplitPoint::TlsExtensionsStart
                | HostnameSplitPoint::TlsExtensionStart(_)
        )
    }

    pub fn offset(self, range: Range<usize>, payload_end: usize) -> Option<usize> {
        self.offset_from(self.point.anchor(range, None)?, payload_end)
    }

    pub fn dns_label_index(self) -> Option<DnsLabelIndex> {
        match self.point {
            HostnameSplitPoint::DnsLabel(_, index) => Some(index),
            _ => None,
        }
    }

    pub fn dns_label_offset(self, label: Range<usize>, payload_end: usize) -> Option<usize> {
        let HostnameSplitPoint::DnsLabel(boundary, _) = self.point else {
            return None;
        };
        if label.is_empty() {
            return None;
        }
        self.offset_from(boundary.anchor(label), payload_end)
    }

    pub fn sni_offset(
        self,
        range: Range<usize>,
        extension_data_start: usize,
        hello_end: usize,
    ) -> Option<usize> {
        self.tls_offset(Some((range, extension_data_start)), hello_end)
    }

    pub fn tls_offset(self, sni: Option<(Range<usize>, usize)>, hello_end: usize) -> Option<usize> {
        self.tls_offset_with_fields(sni, hello_end, TlsHelloFields::default())
    }

    pub fn tls_offset_with_fields(
        self,
        sni: Option<(Range<usize>, usize)>,
        hello_end: usize,
        fields: TlsHelloFields,
    ) -> Option<usize> {
        self.tls_offset_with_extensions(sni, hello_end, fields, |_| None)
    }

    pub fn tls_offset_with_extensions(
        self,
        sni: Option<(Range<usize>, usize)>,
        hello_end: usize,
        fields: TlsHelloFields,
        extension_offset: impl Fn(u16) -> Option<usize>,
    ) -> Option<usize> {
        let minimum = usize::from(!self.is_client_hello_boundary());
        let anchor = match self.point {
            HostnameSplitPoint::TlsClientHelloStart => 0,
            HostnameSplitPoint::TlsClientHelloEnd => hello_end,
            HostnameSplitPoint::TlsCipherSuitesStart => fields.cipher_suites_start?,
            HostnameSplitPoint::TlsExtensionsStart => fields.extensions_start?,
            HostnameSplitPoint::TlsExtensionStart(id) => extension_offset(id)?,
            point => {
                let (range, extension_data_start) = sni?;
                point.anchor(range, Some(extension_data_start))?
            }
        };
        self.offset_in(anchor, minimum..=hello_end)
    }

    pub fn http_offset(
        self,
        method_end: usize,
        request_target: Range<usize>,
        host: Option<(Range<usize>, usize)>,
        head_end: usize,
    ) -> Option<usize> {
        let anchor = match self.point {
            HostnameSplitPoint::HttpMethodEnd => method_end,
            HostnameSplitPoint::HttpRequestTargetStart => request_target.start,
            HostnameSplitPoint::HttpRequestTargetEnd => request_target.end,
            HostnameSplitPoint::HttpHostHeaderStart => host?.1,
            point => point.anchor(host?.0, None)?,
        };
        self.offset_from(anchor, head_end)
    }

    fn offset_from(self, anchor: usize, payload_end: usize) -> Option<usize> {
        self.offset_in(anchor, 1..=payload_end)
    }

    fn offset_in(self, anchor: usize, bounds: core::ops::RangeInclusive<usize>) -> Option<usize> {
        let delta = isize::try_from(self.delta).ok()?;
        let offset = anchor.checked_add_signed(delta)?;
        bounds.contains(&offset).then_some(offset)
    }
}

impl From<HostnameSplitPoint> for HostnameMarker {
    fn from(point: HostnameSplitPoint) -> Self {
        Self::new(point, 0)
    }
}
