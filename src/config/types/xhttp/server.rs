use super::*;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct XhttpServerRecord<P> {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub matching_headers: BTreeMap<String, OneOrSome<String>>,
    #[serde(default)]
    pub mode: XhttpMode,
    #[serde(default)]
    pub http_version: XhttpVersion,
    #[serde(
        default,
        alias = "sessionIDPlacement",
        alias = "sessionPlacement",
        skip_serializing_if = "XhttpPlacement::is_path"
    )]
    pub session_id_placement: XhttpPlacement,
    #[serde(
        default,
        alias = "sessionIDKey",
        alias = "sessionKey",
        skip_serializing_if = "Option::is_none"
    )]
    pub session_id_key: Option<String>,
    #[serde(
        default,
        alias = "seqPlacement",
        skip_serializing_if = "XhttpPlacement::is_path"
    )]
    pub seq_placement: XhttpPlacement,
    #[serde(default, alias = "seqKey", skip_serializing_if = "Option::is_none")]
    pub seq_key: Option<String>,
    #[serde(flatten)]
    pub uplink: XhttpUplink,
    #[serde(flatten)]
    pub padding: XhttpPadding,
    #[serde(flatten)]
    pub session_ids: XhttpSessionId,
    #[serde(default, alias = "xPaddingBytes")]
    pub x_padding_bytes: XhttpRange,
    #[serde(default, alias = "scMaxEachPostBytes")]
    pub sc_max_each_post_bytes: XhttpRange,
    #[serde(default, alias = "scMaxBufferedPosts")]
    pub sc_max_buffered_posts: usize,
    #[serde(default, alias = "scStreamUpServerSecs")]
    pub sc_stream_up_server_secs: XhttpRange,
    #[serde(default, alias = "serverMaxHeaderBytes")]
    pub server_max_header_bytes: usize,
    #[serde(default, alias = "noSSEHeader")]
    pub no_sse_header: bool,
    #[serde(default, alias = "h2Params", skip_serializing_if = "Option::is_none")]
    pub h2_params: Option<XhttpH2Params>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmux: Option<XhttpXmux>,
    #[serde(default, alias = "quicParams", skip_serializing_if = "Option::is_none")]
    pub quic_params: Option<XhttpQuicParams>,
    #[serde(default)]
    pub limits: XhttpLimits,
    pub protocol: Box<P>,
}

pub type XhttpServerConfig = XhttpServerRecord<ServerProxyConfig>;

impl<P> XhttpServerRecord<P> {
    pub(crate) fn metadata(&self) -> XhttpMetadata<'_> {
        XhttpMetadata::new(
            self.session_id_placement,
            self.session_id_key.as_deref(),
            self.seq_placement,
            self.seq_key.as_deref(),
        )
    }

    fn validate_wire(&self) -> io::Result<()> {
        validate_path_and_host(&self.path, self.host.as_deref(), self.metadata())?;
        self.uplink.validate(self.mode)?;
        self.padding.validate()?;
        cookies::validate_upload(
            self.metadata(),
            &self.padding,
            self.mode,
            &self.uplink,
            None,
        )?;
        self.session_ids.validate(self.session_id_placement)
    }

    fn validate_settings(&self, nested_xhttp: bool) -> io::Result<()> {
        self.validate_wire()?;
        if let Some(h2) = &self.h2_params {
            h2.validate()?;
        }
        if let Some(xmux) = &self.xmux {
            xmux.validate()?;
        }
        validate_header_names("matching_headers", self.matching_headers.keys())?;
        validate_header_values(
            "matching_headers",
            self.matching_headers.values().flat_map(OneOrSome::iter),
        )?;
        if nested_xhttp {
            return Err(invalid("nested XHTTP is not supported"));
        }
        self.validate_packet_limits()
    }

    fn validate_packet_limits(&self) -> io::Result<()> {
        self.limits.validate()?;
        if self.mode != XhttpMode::StreamOne
            && self.limits.max_requests.is_some_and(|limit| limit < 2)
        {
            return Err(invalid(
                "XHTTP split server modes require at least two aggregate requests",
            ));
        }
        if self.x_padding_bytes.bounds((100, 1000), false)?.1 > MAX_PADDING_BYTES {
            return Err(invalid("XHTTP padding must not exceed 65536 bytes"));
        }
        self.validate_packet_size()?;
        self.sc_stream_up_server_secs.bounds((20, 80), true)?;
        Ok(())
    }

    fn validate_packet_size(&self) -> io::Result<()> {
        let (min, max) = self
            .sc_max_each_post_bytes
            .bounds((1_000_000, 1_000_000), false)?;
        if min == 0 {
            return Err(invalid("XHTTP packet size must be positive"));
        }
        if matches!(self.mode, XhttpMode::Auto | XhttpMode::PacketUp) {
            self.check_byte_budget(max as usize)?;
        }
        Ok(())
    }

    fn check_byte_budget(&self, max: usize) -> io::Result<()> {
        if self
            .limits
            .session_byte_limit()
            .is_some_and(|limit| max > limit)
        {
            return Err(invalid(
                "XHTTP maximum packet size exceeds the session byte budget",
            ));
        }
        if self
            .limits
            .max_buffered_bytes
            .is_some_and(|limit| max > limit)
        {
            return Err(invalid(
                "XHTTP maximum packet size exceeds the global byte budget",
            ));
        }
        Ok(())
    }

    fn allowed_alpn(&self) -> io::Result<&'static [&'static str]> {
        Ok(match self.http_version {
            XhttpVersion::Auto => &["h2", "http/1.1"],
            XhttpVersion::H1 => &["http/1.1"],
            XhttpVersion::H2 => &["h2"],
            XhttpVersion::H3 => return Err(invalid("H3 requires QUIC transport")),
        })
    }

    pub(crate) fn tls_alpn(
        &self,
        protocols: &crate::option_util::NoneOrSome<String>,
    ) -> io::Result<Vec<String>> {
        let allowed = self.allowed_alpn()?;
        if protocols.is_unspecified() {
            return Ok(allowed
                .iter()
                .map(|protocol| (*protocol).to_owned())
                .collect());
        }
        let protocols = protocols.clone().into_vec();
        if protocols
            .iter()
            .any(|protocol| !allowed.contains(&protocol.as_str()))
            || (protocols.is_empty() && self.http_version == XhttpVersion::H2)
        {
            return Err(invalid("XHTTP TLS ALPN conflicts with HTTP version"));
        }
        Ok(protocols)
    }
    pub fn header_limit(&self) -> usize {
        if self.server_max_header_bytes == 0 {
            8192
        } else {
            self.server_max_header_bytes
        }
    }
    pub fn buffered_posts(&self) -> usize {
        if self.sc_max_buffered_posts == 0 {
            30
        } else {
            self.sc_max_buffered_posts
        }
    }
}

impl XhttpServerConfig {
    pub fn validate(&self) -> io::Result<()> {
        self.validate_settings(contains_server(&self.protocol))
    }
}
impl ResolvedXhttpServerConfig {
    pub fn validate(&self) -> io::Result<()> {
        self.validate_settings(contains_resolved_server(&self.protocol))
    }
}
