use super::*;
use std::io;
pub(super) struct Target {
    version: String,
    destination: NetLocation,
    request: Option<String>,
}
impl Target {
    fn parse(line: &str) -> io::Result<Self> {
        validate_line(line)?;
        let version = line[line.len() - 8..].to_string();
        let (destination, request) = if line.starts_with("CONNECT ") {
            (
                NetLocation::from_authority(&line[8..line.len() - 9], None)?,
                None,
            )
        } else {
            let (target, request) = parse_http_forward_line(line, &version)?;
            (target, Some(request))
        };
        Ok(Self {
            destination,
            version,
            request,
        })
    }
    fn append(&mut self, line: &str) -> io::Result<()> {
        let Some(request) = &mut self.request else {
            debug!("Ignored HTTP CONNECT request header");
            return Ok(());
        };
        if connection_header(line) {
            return Ok(());
        }
        request.push_str(line);
        request.push_str("\r\n");

        if request.len() > 16384 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP GET request is too long",
            ));
        }
        Ok(())
    }
    fn error(&self, missing: bool) -> &'static str {
        match (self.request.is_some(), missing) {
            (false, true) => "Missing HTTP CONNECT authentication",
            (false, false) => "Incorrect HTTP CONNECT authentication",
            (true, true) => "Missing HTTP GET authentication",
            (true, false) => "Incorrect HTTP GET authentication",
        }
    }
    fn finish(self, reader: &mut StreamReader) -> HttpForwardDraft {
        let Self {
            version,
            destination,
            request,
        } = self;
        match request {
            Some(mut request) => {
                request.push_str("Connection: close\r\n\r\n");
                let mut bytes = request.into_bytes();
                bytes.extend_from_slice(reader.unparsed_data());
                HttpForwardDraft {
                    target: destination,
                    success: None,
                    prefix: Some(bytes.into_boxed_slice()),
                    flush: false,
                }
            }
            None => connect_draft(destination, version, reader),
        }
    }
}
fn connect_draft(
    remote_location: NetLocation,
    http_version: String,
    stream_reader: &mut StreamReader,
) -> HttpForwardDraft {
    // We need an initial flush for this line.
    let connection_success_response = Some(
        format!("{http_version} 200 Connection established\r\n\r\n")
            .into_bytes()
            .into_boxed_slice(),
    );

    HttpForwardDraft {
        target: remote_location,
        success: connection_success_response,
        prefix: stream_reader.unparsed_data_owned(),
        flush: true,
    }
}
fn validate_line(line: &str) -> io::Result<()> {
    if !line.ends_with(" HTTP/1.0") && !line.ends_with(" HTTP/1.1") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Unrecognized http request: {line}"),
        ));
    }

    // GET = 3 (smaller than CONNECT)
    // HTTP/1.1 = 8
    // min address a.ab = 4
    // port 1
    // 3 spaces
    // total = 19
    if line.len() < 19 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Invalid http request: {line}"),
        ));
    }
    Ok(())
}
fn parse_http_forward_line(
    line: &str,
    http_version: &str,
) -> std::io::Result<(NetLocation, String)> {
    let line = &line[0..line.len() - 9];

    let space_index = line.find(' ').ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Unrecognized http request: {line} {http_version}"),
        )
    })?;

    let directive = &line[0..space_index];
    let url = &line[space_index + 1..];

    parse_url(url, directive, http_version)
}
fn parse_url(url: &str, directive: &str, http_version: &str) -> io::Result<(NetLocation, String)> {
    if !url.starts_with("http://") {
        // we can't handle https
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Unsupported http forward url: {url}"),
        ));
    }

    let url = &url[7..]; // strip "http://"

    let (address, location) = match url.find('/') {
        Some(i) => (&url[0..i], &url[i..]),
        None => (url, "/"),
    };

    let remote_location = NetLocation::from_authority(address, Some(80))?;

    let request = format!("{directive} {location} {http_version}\r\n");

    Ok((remote_location, request))
}
impl HttpInput {
    pub(super) async fn request(
        &mut self,
        auth_token: Option<&str>,
    ) -> io::Result<HttpForwardDraft> {
        let mut target = Target::parse(self.reader.read_line(&mut self.stream).await?)?;
        let mut expected = auth_token;
        loop {
            let line = self.reader.read_line(&mut self.stream).await?;
            if line.is_empty() {
                break;
            }
            target.header(&mut self.stream, line, &mut expected).await?;
        }
        if expected.is_some() {
            return self.missing(&target).await;
        }
        Ok(target.finish(&mut self.reader))
    }
    async fn missing(&mut self, target: &Target) -> io::Result<HttpForwardDraft> {
        authentication_challenge(&mut self.stream, &target.version).await?;
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            target.error(true),
        ))
    }
}
fn connection_header(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.starts_with(CONNECTION_HEADER_PREFIX) || lower.starts_with(PROXY_CONNECTION_HEADER_PREFIX)
}
impl Target {
    async fn header(
        &mut self,
        stream: &mut Box<dyn AsyncStream>,
        line: &str,
        expected: &mut Option<&str>,
    ) -> io::Result<()> {
        let Some(token) = auth_value(line) else {
            return self.append(line);
        };
        if let Some(secret) = expected.take() {
            validate_http_auth_header(stream, &self.version, token, secret, self.error(false))
                .await?;
        }
        Ok(())
    }
}
fn auth_value(line: &str) -> Option<&[u8]> {
    let bytes = line.as_bytes();
    let size = PROXY_AUTH_HEADER_PREFIX.len();
    if bytes.len() > size + 1
        && bytes[..size].eq_ignore_ascii_case(PROXY_AUTH_HEADER_PREFIX.as_bytes())
    {
        Some(&bytes[size..])
    } else {
        None
    }
}
