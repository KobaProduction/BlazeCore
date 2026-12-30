use super::*;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, bound(deserialize = "P: Deserialize<'de>"))]
pub struct XhttpDownloadSettings<P> {
    pub address: NetLocation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_version: Option<XhttpVersion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<Transport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_settings: Option<TcpConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_settings: Option<ClientQuicConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security: Option<Box<P>>,
    #[serde(
        default,
        alias = "sessionIDPlacement",
        skip_serializing_if = "Option::is_none"
    )]
    pub session_id_placement: Option<XhttpPlacement>,
    #[serde(
        default,
        alias = "sessionIDKey",
        skip_serializing_if = "Option::is_none"
    )]
    pub session_id_key: Option<String>,
    #[serde(
        default,
        alias = "seqPlacement",
        skip_serializing_if = "Option::is_none"
    )]
    pub seq_placement: Option<XhttpPlacement>,
    #[serde(default, alias = "seqKey", skip_serializing_if = "Option::is_none")]
    pub seq_key: Option<String>,
    #[serde(
        default,
        alias = "xPaddingBytes",
        skip_serializing_if = "Option::is_none"
    )]
    pub x_padding_bytes: Option<XhttpRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub padding: Option<XhttpPadding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmux: Option<XhttpXmux>,
    #[serde(default, alias = "quicParams", skip_serializing_if = "Option::is_none")]
    pub quic_params: Option<XhttpQuicParams>,
}

impl<P> XhttpDownloadSettings<P> {
    pub(crate) fn map_security<T>(self, convert: impl FnOnce(P) -> T) -> XhttpDownloadSettings<T> {
        XhttpDownloadSettings {
            address: self.address,
            host: self.host,
            path: self.path,
            headers: self.headers,
            http_version: self.http_version,
            transport: self.transport,
            tcp_settings: self.tcp_settings,
            quic_settings: self.quic_settings,
            security: self.security.map(|security| Box::new(convert(*security))),
            session_id_placement: self.session_id_placement,
            session_id_key: self.session_id_key,
            seq_placement: self.seq_placement,
            seq_key: self.seq_key,
            x_padding_bytes: self.x_padding_bytes,
            padding: self.padding,
            xmux: self.xmux,
            quic_params: self.quic_params,
        }
    }

    pub(crate) fn metadata<'a>(&'a self, upload: &'a XhttpClientRecord<P>) -> XhttpMetadata<'a> {
        XhttpMetadata::new(
            self.session_id_placement
                .unwrap_or(upload.session_id_placement),
            self.session_id_key
                .as_deref()
                .or(upload.session_id_key.as_deref()),
            self.seq_placement.unwrap_or(upload.seq_placement),
            self.seq_key.as_deref().or(upload.seq_key.as_deref()),
        )
    }

    pub(crate) fn padding<'a>(
        &'a self,
        upload: &'a XhttpClientRecord<P>,
    ) -> (&'a XhttpPadding, &'a XhttpRange) {
        (
            self.padding.as_ref().unwrap_or(&upload.padding),
            self.x_padding_bytes
                .as_ref()
                .unwrap_or(&upload.x_padding_bytes),
        )
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, bound(deserialize = "P: Deserialize<'de>"))]
pub struct XhttpClientRecord<P> {
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub host: Option<String>,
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
    #[serde(default, alias = "scMinPostsIntervalMs")]
    pub sc_min_posts_interval_ms: XhttpRange,
    #[serde(default, alias = "noGRPCHeader")]
    pub no_grpc_header: bool,
    #[serde(default = "default_download_idle_timeout_secs")]
    pub download_idle_timeout_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_settings: Option<XhttpDownloadSettings<P>>,
    #[serde(default = "default_packet_pipeline_depth")]
    pub packet_pipeline_depth: usize,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub limits: XhttpLimits,
    #[serde(default)]
    pub pool: XhttpPool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmux: Option<XhttpXmux>,
    #[serde(default, alias = "quicParams", skip_serializing_if = "Option::is_none")]
    pub quic_params: Option<XhttpQuicParams>,
    pub protocol: Box<P>,
}

pub type XhttpClientConfig = XhttpClientRecord<ClientProxyConfig>;

fn default_download_idle_timeout_secs() -> u64 {
    15 * 60
}

fn default_packet_pipeline_depth() -> usize {
    30
}

impl<P> XhttpClientRecord<P> {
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
            Some(&self.headers),
        )?;
        self.session_ids.validate(self.session_id_placement)
    }

    fn validate_settings(&self, inner_direct: bool) -> io::Result<()> {
        self.validate_wire()?;
        if let Some(xmux) = &self.xmux {
            xmux.validate()?;
        }
        if let Some(download) = &self.download_settings {
            self.validate_download(download)?;
        }
        self.limits.validate()?;
        self.validate_packet_limits()?;
        if inner_direct {
            return Err(invalid("direct cannot be an XHTTP inner protocol"));
        }
        validate_header_names("headers", self.headers.keys())?;
        validate_header_values("headers", self.headers.values())?;
        Ok(())
    }

    fn validate_packet_limits(&self) -> io::Result<()> {
        if self.download_idle_timeout_secs == 0 {
            return Err(invalid("XHTTP download idle timeout must be positive"));
        }
        if self.packet_pipeline_depth == 0 {
            return Err(invalid("XHTTP packet pipeline depth must be positive"));
        }
        if self.x_padding_bytes.bounds((100, 1000), false)?.1 > MAX_PADDING_BYTES {
            return Err(invalid("XHTTP padding must not exceed 65536 bytes"));
        }
        self.validate_pool()
    }

    fn validate_pool(&self) -> io::Result<()> {
        let (min, _) = self
            .sc_max_each_post_bytes
            .bounds((1_000_000, 1_000_000), false)?;
        self.sc_min_posts_interval_ms.bounds((30, 30), false)?;
        if min == 0
            || self.pool.max_connections == Some(0)
            || self.pool.max_h1_connections == 0
            || self.pool.max_h1_connections > tokio::sync::Semaphore::MAX_PERMITS
            || self.pool.idle_timeout_secs == 0
        {
            return Err(invalid(
                "XHTTP packet size and pool limits must be positive",
            ));
        }
        Ok(())
    }

    fn validate_download(&self, download: &XhttpDownloadSettings<P>) -> io::Result<()> {
        self.validate_destination(download)?;
        validate_path_and_host(
            download.path.as_deref().unwrap_or(&self.path),
            download.host.as_deref(),
            download.metadata(self),
        )?;
        self.session_ids
            .validate(download.metadata(self).session.placement)?;
        self.validate_padding(download)?;
        validate_header_names("download headers", download.headers.keys())?;
        validate_header_values("download headers", download.headers.values())
    }

    fn validate_destination(&self, download: &XhttpDownloadSettings<P>) -> io::Result<()> {
        if download.address.port() == 0
            || download
                .address
                .to_socket_addr_nonblocking()
                .is_some_and(|address| address.ip().is_unspecified())
        {
            return Err(invalid("XHTTP download requires a destination and port"));
        }
        if self.mode == XhttpMode::StreamOne {
            return Err(invalid("XHTTP stream-one cannot use download_settings"));
        }
        if matches!(download.transport, Some(Transport::Udp)) {
            return Err(invalid("XHTTP download supports TCP or QUIC transport"));
        }
        Ok(())
    }

    fn validate_padding(&self, download: &XhttpDownloadSettings<P>) -> io::Result<()> {
        let (padding, bytes) = download.padding(self);
        padding.validate()?;
        let cookie = cookies::header(&download.headers).or_else(|| cookies::header(&self.headers));
        cookies::validate(download.metadata(self), padding, None, cookie)?;
        if let Some(xmux) = &download.xmux {
            xmux.validate()?;
        }
        if bytes.bounds((100, 1000), false)?.1 > MAX_PADDING_BYTES {
            return Err(invalid(
                "XHTTP download padding must not exceed 65536 bytes",
            ));
        }
        Ok(())
    }
}

impl XhttpClientConfig {
    pub fn validate(&self) -> io::Result<()> {
        self.validate_settings(self.protocol.is_direct())?;
        let security = self
            .download_settings
            .as_ref()
            .and_then(|download| download.security.as_deref());
        validate_security(security)
    }
}

fn validate_security(security: Option<&ClientProxyConfig>) -> io::Result<()> {
    match security {
        None | Some(ClientProxyConfig::Direct) => Ok(()),
        Some(ClientProxyConfig::Tls(tls))
            if !tls.vision && matches!(tls.protocol.as_ref(), ClientProxyConfig::PortForward) =>
        {
            Ok(())
        }
        Some(ClientProxyConfig::Reality {
            vision: false,
            protocol,
            ..
        }) if matches!(protocol.as_ref(), ClientProxyConfig::PortForward) => Ok(()),
        _ => Err(invalid(
            "XHTTP download security uses direct, or TLS/REALITY with a port_forward inner protocol",
        )),
    }
}

impl ResolvedXhttpClientConfig {
    pub fn validate(&self) -> io::Result<()> {
        self.validate_settings(self.protocol.is_direct())
    }
}
