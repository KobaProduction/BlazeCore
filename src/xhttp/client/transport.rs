use super::*;
type Io = Box<dyn crate::async_stream::AsyncStream>;
mod setup;
impl Client {
    pub(super) fn download_version(&self) -> XhttpVersion {
        self.download
            .as_ref()
            .and_then(|download| download.carrier.as_ref())
            .map_or(self.version, |carrier| carrier.version)
    }

    pub(super) async fn dial(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        separate_download: bool,
    ) -> io::Result<Arc<Carrier>> {
        let alternate = self.download.as_ref().filter(|_| separate_download);
        let version = alternate.map_or(self.version, |_| self.download_version());
        let alternate_security = alternate.and_then(|download| download.carrier.as_ref());
        let security = alternate_security.map_or(&self.security, |carrier| &carrier.security);
        if let Some(browser) = self.config.browser.bridge(security) {
            dialer
                .native_socket_resolver()
                .map_err(|_| crate::xhttp::browser::Dialer::first_hop_error())?;
            return Ok(Carrier::browser(browser.clone()));
        }
        let timeout = Duration::from_secs(self.config.limits.setup_timeout_secs);
        tokio::time::timeout(timeout, self.native_carrier(dialer, alternate, version)).await?
    }
    async fn native_carrier(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        alternate: Option<&Download>,
        version: XhttpVersion,
    ) -> io::Result<Arc<Carrier>> {
        let header_limit = 8192 + MAX_PADDING_BYTES as usize;
        if version == XhttpVersion::H3 {
            return Carrier::quic(self.open_quic(dialer, alternate).await?, header_limit).await;
        }
        if let Some(tcp) = self.first_hop_tls(dialer, alternate).await? {
            return tcp
                .setup(|raw| self.prepare_tcp(raw, alternate, version))
                .await;
        }
        let stream = self.open_tcp(dialer, alternate, version).await?;
        self.start_tcp(stream, alternate, version).await
    }
    fn keep_alive(&self, separate_download: bool) -> Option<Duration> {
        let xmux = if separate_download {
            self.config
                .download_settings
                .as_ref()
                .and_then(|settings| settings.xmux.as_ref())
        } else {
            self.config.xmux.as_ref()
        };
        XhttpXmux::keep_alive(xmux, 45)
    }
    async fn open_quic(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        download: Option<&Download>,
    ) -> io::Result<crate::tcp::carrier_dialer::QuicCarrier> {
        let Some(download) = download else {
            return dialer.open_quic().await;
        };
        if let Some(socket) = download
            .carrier
            .as_ref()
            .and_then(|carrier| carrier.socket.as_ref())
        {
            let resolver = dialer.native_socket_resolver()?;
            return socket
                .get()
                .await?
                .connect_quic(resolver, &download.address.clone().into())
                .await;
        }
        dialer.open_quic_to(&download.address).await
    }

    pub(super) async fn open_tcp(
        &self,
        dialer: &Arc<dyn CarrierDialer>,
        download: Option<&Download>,
        version: XhttpVersion,
    ) -> io::Result<Box<dyn crate::async_stream::AsyncStream>> {
        let endpoint = download.map_or(&self.endpoint, |download| &download.address);
        let alternate = download.and_then(|download| download.carrier.as_ref());
        let stream = raw_tcp(dialer, endpoint, alternate, download.is_some()).await?;
        self.wrap_tcp(stream, download, version).await
    }

    async fn wrap_tcp(
        &self,
        mut stream: Io,
        download: Option<&Download>,
        version: XhttpVersion,
    ) -> io::Result<Io> {
        let endpoint = download.map_or(&self.endpoint, |download| &download.address);
        let alternate = download.and_then(|download| download.carrier.as_ref());
        let masks = alternate.map_or(&self.masks, |carrier| &carrier.masks);
        for config in masks {
            stream = Box::new(crate::sudoku_mask::SudokuStream::new(
                stream,
                config.clone(),
                crate::sudoku_mask::Role::Client,
            ));
        }
        let security = alternate.map_or(&self.security, |carrier| &carrier.security);
        security.wrap(stream, endpoint, version).await
    }
    pub(super) fn header_timeout(&self) -> Duration {
        Duration::from_secs(self.config.limits.response_header_timeout_secs)
    }

    pub(super) fn request(
        &self,
        session: &str,
        sequence: Option<u64>,
        upload: bool,
        body: Body,
    ) -> io::Result<Request<Body>> {
        self.build_request(session, sequence, upload, body, None)
    }

    fn build_request(
        &self,
        session: &str,
        sequence: Option<u64>,
        upload: bool,
        body: Body,
        data: Option<&[u8]>,
    ) -> io::Result<Request<Body>> {
        let download = self.download.as_ref().filter(|_| !upload);
        let target = self.target(download);
        let carrier = download.and_then(|download| download.carrier.as_ref());
        let version = carrier.map_or(self.version, |carrier| carrier.version);
        let security = carrier.map_or(&self.security, |carrier| &carrier.security);
        let secure = version == XhttpVersion::H3 || !matches!(security, Security::Plain);
        let transfer = wire::Transfer {
            session,
            sequence,
            upload,
        };
        let mut request =
            wire::request(&self.config, target, secure, transfer, data)?.map(|_| body);
        if version == XhttpVersion::H1 && sequence.is_none() {
            request
                .headers_mut()
                .insert("connection", http::HeaderValue::from_static("close"));
        }
        Ok(request)
    }
    fn target<'a>(&'a self, download: Option<&'a Download>) -> RequestTarget<'a> {
        match download {
            Some(download) => self.download_target(download),
            None => RequestTarget {
                path: &self.path,
                authority: &self.authority,
                headers: &self.config.headers,
                metadata: self.config.metadata(),
                padding: &self.config.padding,
                padding_bytes: &self.config.x_padding_bytes,
            },
        }
    }
    fn download_target<'a>(&'a self, download: &'a Download) -> RequestTarget<'a> {
        let settings = self
            .config
            .download_settings
            .as_ref()
            .expect("configured XHTTP download");
        let (padding, padding_bytes) = settings.padding(&self.config);
        RequestTarget {
            path: &download.path,
            authority: &download.authority,
            headers: &download.headers,
            metadata: settings.metadata(&self.config),
            padding,
            padding_bytes,
        }
    }
    pub(super) fn packet_request(
        &self,
        session: &str,
        sequence: u64,
        chunks: Vec<crate::xhttp::stream::Allocation>,
        size: usize,
    ) -> io::Result<Request<Body>> {
        let uplink = &self.config.uplink;
        if !uplink.uplink_data_placement.includes_body() {
            let mut data = Vec::with_capacity(size);
            for chunk in chunks {
                data.extend_from_slice(&chunk.into_bytes());
            }
            return self.build_request(session, Some(sequence), true, Body::Empty, Some(&data));
        }
        let mut request = self.request(
            session,
            Some(sequence),
            true,
            Body::Chunks(chunks.into_iter().map(|chunk| chunk.into_bytes()).collect()),
        )?;
        request
            .headers_mut()
            .insert(http::header::CONTENT_LENGTH, size.into());
        Ok(request)
    }
}
async fn raw_tcp(
    dialer: &Arc<dyn CarrierDialer>,
    endpoint: &NetLocation,
    alternate: Option<&DownloadCarrier>,
    download: bool,
) -> io::Result<Io> {
    match alternate.and_then(|carrier| carrier.socket.as_ref()) {
        Some(socket) => {
            let resolver = dialer.native_socket_resolver()?;
            socket
                .get()
                .await?
                .connect(resolver, &endpoint.clone().into())
                .await
        }
        None if download => dialer.open_stream_to(endpoint).await,
        None => dialer.open_stream().await,
    }
}
