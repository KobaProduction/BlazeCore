use super::*;
use std::io;
impl HttpTcpClientHandler {
    pub(super) async fn connect_location(
        &self,
        remote_location: ResolvedLocation,
    ) -> std::io::Result<NetLocation> {
        // Resolve hostname to IP if resolver is configured.
        // Bypasses DNS issues when the upstream proxy has DNS problems.
        // Uses pre-resolved address if available, otherwise resolves here.
        let Some(resolver) = &self.resolver else {
            return Ok(remote_location.into_location());
        };
        let resolved_addr = if let Some(resolved_addr) = remote_location.resolved_addr() {
            debug!(
                "HTTP CONNECT using pre-resolved {} -> {}",
                remote_location.location(),
                resolved_addr
            );
            resolved_addr
        } else if remote_location.address().hostname().is_some() {
            resolve_proxy_target(resolver, remote_location.location()).await?
        } else {
            return Ok(remote_location.into_location());
        };
        Ok(socket_location(resolved_addr))
    }
    fn h2_request(&self, location: &NetLocation) -> io::Result<http::Request<()>> {
        let mut request = http::Request::builder()
            .method(http::Method::CONNECT)
            .version(http::Version::HTTP_2)
            .uri(format_authority(location));
        if let Some(auth) = &self.auth_header {
            let mut value = http::HeaderValue::from_str(auth).map_err(std::io::Error::other)?;
            value.set_sensitive(true);
            request = request.header(http::header::PROXY_AUTHORIZATION, value);
        }
        request.body(()).map_err(io::Error::other)
    }
    fn handle_failure(
        &self,
        session: &H2ClientSession,
        error: crate::http2::client::OpenError,
        warm: bool,
    ) -> io::Result<Option<TcpClientSetupResult>> {
        let mut slot = self.session.lock();
        if !error.error.is_reset()
            && slot
                .as_ref()
                .is_some_and(|current| current.same_generation(session))
        {
            *slot = None;
        }
        // A pre-send miss is safe to redial, but submitted CONNECTs are never replayed.
        if warm && !error.sent {
            return Ok(None);
        }
        Err(error.into())
    }
    pub(super) async fn open_h2(
        &self,
        session: H2ClientSession,
        reservation: StreamReservation,
        target: ResolvedLocation,
        warm: bool,
    ) -> std::io::Result<Option<TcpClientSetupResult>> {
        let location = self.connect_location(target).await?;
        let result = reservation.open(self.h2_request(&location)?).await;
        let (response, stream) = match result {
            Ok(result) => result,
            Err(error) => return self.handle_failure(&session, error, warm),
        };
        if !response.status.is_success() {
            return Err(std::io::Error::other(format!(
                "HTTP CONNECT failed: {}",
                response.status
            )));
        }
        Ok(Some(TcpClientSetupResult {
            client_stream: Box::new(stream),
            early_data: None,
        }))
    }
    pub(super) async fn connect_h2(
        &self,
        client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> io::Result<TcpClientSetupResult> {
        // The supplied carrier already embodies the selected route and wrappers.
        let epoch = self.epoch();
        let session = H2ClientSession::new(client_stream).await?;
        let reservation = session.reserve();
        // Only eligible first-hop routes probe reuse before building a carrier.
        if self.reuse_enabled.load(Ordering::Relaxed) {
            let mut slot = self.session.lock();
            self.session_epoch.store(epoch, Ordering::Relaxed);
            *slot = Some(session.clone());
        }
        self.open_h2(session, reservation, remote_location, false)
            .await
            .map(|result| result.expect("cold CONNECT cannot be a reuse miss"))
    }
    pub(super) fn connect_request(&self, location: &NetLocation) -> String {
        let mut connect_str = format!("CONNECT {} HTTP/1.1\r\n", format_authority(location));
        if let Some(ref header) = self.auth_header {
            connect_str.push_str("Proxy-Authorization: ");
            connect_str.push_str(header);
            connect_str.push_str("\r\n");
        }
        connect_str.push_str("\r\n");
        connect_str
    }
}
async fn resolve_proxy_target(
    resolver: &Arc<dyn Resolver>,
    target: &NetLocation,
) -> io::Result<std::net::SocketAddr> {
    let socket_addr = resolve_single_address(resolver, target).await?;
    debug!("HTTP CONNECT resolved {target} -> {socket_addr}");
    Ok(socket_addr)
}
fn socket_location(socket_addr: std::net::SocketAddr) -> NetLocation {
    let address = match socket_addr.ip() {
        std::net::IpAddr::V4(ip) => Address::Ipv4(ip),
        std::net::IpAddr::V6(ip) => Address::Ipv6(ip),
    };
    NetLocation::new(address, socket_addr.port())
}
pub(super) async fn read_response(
    mut client_stream: Box<dyn AsyncStream>,
) -> io::Result<TcpClientSetupResult> {
    let mut stream_reader = StreamReader::new();
    let line = stream_reader.read_line(&mut client_stream).await?;
    check_status(line)?;
    loop {
        let line = stream_reader.read_line(&mut client_stream).await?;
        if line.is_empty() {
            break;
        }
    }

    let early_data = stream_reader.unparsed_data();
    let early_data = (!early_data.is_empty()).then(|| early_data.to_vec());

    Ok(TcpClientSetupResult {
        client_stream,
        early_data,
    })
}
fn check_status(line: &str) -> io::Result<()> {
    // Expected response: HTTP/1.1 200 Connection established\r\n\r\n
    let mut status = line.split(' ');
    if !matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")) || status.next() != Some("200") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("HTTP CONNECT request failed: {line}"),
        ));
    }
    Ok(())
}
