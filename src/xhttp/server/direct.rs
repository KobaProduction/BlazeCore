use super::*;
use http::Version;

impl XhttpServer {
    pub(crate) fn h2_windows(&self) -> Option<(u32, u32)> {
        let config = &self.state.config;
        matches!(config.http_version, XhttpVersion::Auto | XhttpVersion::H2)
            .then(|| config.limits.h2_windows())
    }

    pub(crate) fn permits_h2_cipher(suite: rustls::SupportedCipherSuite) -> bool {
        crate::xhttp::h2_io::permits_cipher(suite)
    }

    pub(crate) fn h2_request_limit(&self) -> usize {
        let state = &self.state;
        state
            .config
            .limits
            .request_limit_with(state.resources.limits())
    }

    pub(crate) async fn handle_h1(
        &self,
        request: Request<hyper::body::Incoming>,
        endpoints: Endpoints,
    ) -> io::Result<Response<Body>> {
        if let Some(status) = self.rejection(&request) {
            return Response::builder()
                .status(status)
                .header("connection", "close")
                .body(Body::Empty)
                .map_err(io::Error::other);
        }
        self.state.clone().h1_request(request, endpoints).await
    }

    pub(crate) async fn handle_h2(
        &self,
        request: Request<h2::RecvStream>,
        mut respond: h2::server::SendResponse<Bytes>,
        endpoints: Endpoints,
    ) {
        if let Some(status) = self.rejection(&request) {
            let response = Response::builder().status(status).body(()).unwrap();
            let _ = respond.send_response(response, true);
            return;
        }
        let Some(permit) = self.state.requests.acquire(1) else {
            respond.send_reset(h2::Reason::REFUSED_STREAM);
            return;
        };
        self.state
            .clone()
            .serve_h2_request(request, respond, endpoints, permit)
            .await;
    }

    fn rejection<B>(&self, request: &Request<B>) -> Option<StatusCode> {
        let config = &self.state.config;
        let h2 = request.version() == Version::HTTP_2;
        let compatible = match config.http_version {
            XhttpVersion::Auto => true,
            XhttpVersion::H1 => !h2,
            XhttpVersion::H2 => h2,
            XhttpVersion::H3 => false,
        };
        if !compatible {
            return Some(StatusCode::HTTP_VERSION_NOT_SUPPORTED);
        }
        (header_bytes(request, h2) > config.header_limit())
            .then_some(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
    }
}

// The shared listener parses a larger envelope. Recheck the selected
// inbound's limit, including pseudo-headers or the H1 request line.
fn header_bytes<B>(request: &Request<B>, h2: bool) -> usize {
    let uri = request.uri();
    let method = request.method().as_str().len();
    let path = uri.path_and_query().map_or(0, |p| p.as_str().len());
    let prefix = if h2 {
        let authority = uri.authority().map_or(0, |a| a.as_str().len());
        let scheme = uri.scheme_str().map_or(0, str::len);
        4 * 32 + ":method:path:scheme:authority".len() + authority + scheme
    } else {
        "  HTTP/1.1\r\n\r\n".len()
    };
    let overhead = if h2 { 32 } else { 4 };
    request
        .headers()
        .iter()
        .map(|(key, value)| key.as_str().len() + value.len() + overhead)
        .sum::<usize>()
        + prefix
        + method
        + path
}
