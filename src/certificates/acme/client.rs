use super::*;
type Request = http::Request<instant_acme::BodyWrapper<Bytes>>;
type Stream = Box<dyn crate::async_stream::AsyncStream>;
type Response = instant_acme::BytesResponse;
type PendingResponse = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<Response, instant_acme::Error>> + Send>,
>;
impl instant_acme::HttpClient for HttpClient {
    fn request(&self, request: Request) -> PendingResponse {
        let client = self.clone();
        Box::pin(async move {
            client.last.lock().take();
            let result = tokio::time::timeout(REQUEST_TIMEOUT, client.exchange(request)).await;
            result
                .map_err(|_| instant_acme::Error::Timeout(None))?
                .map_err(|error| instant_acme::Error::Other(Box::new(error)))
        })
    }
}
impl HttpClient {
    async fn exchange(&self, mut request: Request) -> io::Result<Response> {
        let request_url = request.uri().to_string();
        let stream = self.connect(&request_url).await?;
        let is_directory = self.prepare(&mut request)?;
        self.send(stream, request, request_url, is_directory).await
    }
    async fn connect(&self, request_url: &str) -> io::Result<Stream> {
        let url = validate_url(request_url)?;
        if url.scheme() == "http" && !self.directory.starts_with("http://") {
            return Err(invalid(
                "ACME HTTPS directory cannot downgrade to HTTP endpoints",
            ));
        }
        let host = url
            .host_str()
            .ok_or_else(|| invalid("ACME URL has no host"))?
            .trim_matches(['[', ']']);
        let stream = self
            .open_tcp(host, url.port_or_known_default().unwrap())
            .await?;
        if url.scheme() == "https" {
            self.handshake(stream, host).await
        } else {
            Ok(Box::new(stream))
        }
    }
    async fn open_tcp(&self, host: &str, port: u16) -> io::Result<tokio::net::TcpStream> {
        let location = crate::address::NetLocation::new(crate::address::parse_address(host)?, port);
        let mut addresses = self.runtime.resolve_location(&location).await?;
        addresses.truncate(8);
        let egress = self.runtime.egress();
        egress.retain_tcp_candidates(&mut addresses)?;
        for address in addresses {
            let socket = egress.tcp_for(None, address)?;
            if let Ok(Ok(connected)) =
                tokio::time::timeout(Duration::from_secs(5), socket.connect(address)).await
            {
                return Ok(connected);
            }
        }
        Err(io::Error::other("ACME connection failed"))
    }
    async fn handshake(&self, stream: tokio::net::TcpStream, host: &str) -> io::Result<Stream> {
        let name = rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|_| invalid("invalid ACME TLS hostname"))?;
        let connection =
            rustls::ClientConnection::new(self.tls.clone(), name).map_err(io::Error::other)?;
        Ok(Box::new(
            crate::crypto::CryptoTlsStream::handshake(
                stream,
                crate::crypto::TlsConnection::new(connection),
                crate::crypto::TlsReadMode::Stream,
                &[],
            )
            .await?,
        ))
    }
    fn prepare(&self, request: &mut Request) -> io::Result<bool> {
        let authority = request
            .uri()
            .authority()
            .ok_or_else(|| invalid("ACME URI has no authority"))?
            .as_str()
            .to_owned();
        let is_directory = request.uri()
            == &self
                .directory
                .parse::<http::Uri>()
                .map_err(|_| invalid("invalid ACME directory URI"))?;
        set_headers(request, &authority)?;
        *request.uri_mut() = request
            .uri()
            .path_and_query()
            .map_or("/", |path| path.as_str())
            .parse()
            .map_err(|_| invalid("invalid ACME path"))?;
        Ok(is_directory)
    }
    async fn send(
        &self,
        stream: Stream,
        request: Request,
        request_url: String,
        is_directory: bool,
    ) -> io::Result<Response> {
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(32 * 1024)
            .handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .map_err(io::Error::other)?;
        let response = self.send_request(&mut sender, request, request_url, is_directory);
        tokio::pin!(response, connection);
        tokio::select! {
            _result = &mut response => _result,
            _result = &mut connection => {
                _result.map_err(io::Error::other)?;
                response.await
            }
        }
    }
    async fn send_request(
        &self,
        sender: &mut hyper::client::conn::http1::SendRequest<instant_acme::BodyWrapper<Bytes>>,
        request: Request,
        request_url: String,
        is_directory: bool,
    ) -> io::Result<Response> {
        let response = sender
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        self.response(response, request_url, is_directory).await
    }
    async fn response(
        &self,
        response: http::Response<hyper::body::Incoming>,
        request_url: String,
        is_directory: bool,
    ) -> io::Result<Response> {
        let (parts, body) = response.into_parts();
        check_headers(&parts.headers)?;
        let retry_after = parse_retry_after(&parts.headers)?;
        *self.last.lock() = Some(ResponseMetadata {
            url: request_url,
            status: parts.status,
            retry_after,
        });
        let bytes = response_bytes(body).await?;
        if is_directory {
            validate_directory(parts.status, &bytes, self.terms.as_deref())?;
        }
        Ok::<_, io::Error>(instant_acme::BytesResponse::from(
            http::Response::from_parts(parts, Full::new(bytes)),
        ))
    }
}
async fn response_bytes(body: hyper::body::Incoming) -> io::Result<Bytes> {
    let bytes = Limited::new(body, MAX_RESPONSE)
        .collect()
        .await
        .map_err(|_| io::Error::other("ACME response failed or exceeded 1 MiB"))?
        .to_bytes();
    Ok(bytes)
}
fn check_headers(headers: &http::HeaderMap) -> io::Result<()> {
    if headers
        .iter()
        .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 4)
        .sum::<usize>()
        > 32 * 1024
    {
        return Err(io::Error::other("ACME response headers exceed 32 KiB"));
    }
    Ok(())
}
fn set_headers(request: &mut Request, authority: &str) -> io::Result<()> {
    request.headers_mut().insert(
        http::header::HOST,
        authority
            .parse()
            .map_err(|_| invalid("invalid ACME host"))?,
    );
    request.headers_mut().insert(
        http::header::CONNECTION,
        http::HeaderValue::from_static("close"),
    );
    Ok(())
}
