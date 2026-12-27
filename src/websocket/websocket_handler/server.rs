use super::*;
use std::io;

const BAD_REQUEST: &str = "400 Bad Request";

#[async_trait]
impl TcpServerHandler for WebsocketTcpServerHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        let (request, key) = read_request(&mut server_stream).await?;
        let path = match request.validate(&key) {
            Ok(data) => data,
            Err(status) => return Err(reject_upgrade(&mut server_stream, status).await),
        };
        let candidates = self.candidates(path, &request.headers);
        let Some(target) = candidates.first() else {
            return Err(reject_upgrade(&mut server_stream, "404 Not Found").await);
        };
        let early = target.early_settings(&request, &candidates)?;
        let upgrade = target.upgrade(&request, path, &early, key)?;
        upgrade.respond(&mut server_stream).await?;
        let stream = upgrade.wrap(server_stream, target, request.stream_reader);
        let mut result = target.handler.setup_server_stream(stream).await?;

        result.set_need_initial_flush(true);
        Ok(result)
    }
}

async fn read_request(stream: &mut Box<dyn AsyncStream>) -> io::Result<(ParsedHttpData, String)> {
    let mut request = match ParsedHttpData::parse(stream).await {
        Ok(parsed) => parsed,
        Err(_) => return Err(reject_upgrade(stream, BAD_REQUEST).await),
    };
    let key = request
        .headers
        .remove("sec-websocket-key")
        .unwrap_or_default();
    Ok((request, key))
}
impl ParsedHttpData {
    fn validate(&self, key: &str) -> Result<&str, &'static str> {
        let path = self
            .first_line
            .strip_prefix("GET ")
            .and_then(|line| line.strip_suffix(" HTTP/1.1"))
            .filter(|path| path.starts_with('/') && !path.bytes().any(|b| b.is_ascii_whitespace()))
            .ok_or(BAD_REQUEST)?;
        if !self.can_upgrade() || !BASE64.decode(key).is_ok_and(|bytes| bytes.len() == 16) {
            return Err(BAD_REQUEST);
        }
        match self
            .headers
            .get("sec-websocket-version")
            .map(String::as_str)
        {
            Some("13") => Ok(path),
            None | Some("") => Err(BAD_REQUEST),
            _ => Err("426 Upgrade Required"),
        }
    }
    fn can_upgrade(&self) -> bool {
        let valid_host = self.headers.get("host").is_some_and(|host| {
            host.parse::<http::uri::Authority>()
                .is_ok_and(|authority| !authority.host().is_empty())
        });

        valid_host
            && has_token(&self.headers, "upgrade", "websocket")
            && has_token(&self.headers, "connection", "upgrade")
    }
}
impl WebsocketTcpServerHandler {
    fn candidates(
        &self,
        request_path: &str,
        request_headers: &HashMap<String, String>,
    ) -> Vec<&WebsocketServerTarget> {
        self.server_targets
            .iter()
            .filter(|target| target.matches(request_path, request_headers))
            .collect()
    }
}
impl WebsocketServerTarget {
    fn matches(&self, request_path: &str, request_headers: &HashMap<String, String>) -> bool {
        let path_matches = match &self.matching_path {
            Some(path) if self.early_data.path_mode() => request_path.starts_with(path),
            Some(path) => path == request_path,
            None => true,
        };
        path_matches
            && self.matching_headers.as_ref().is_none_or(|headers| {
                headers
                    .iter()
                    .all(|(key, value)| request_headers.get(key) == Some(value))
            })
    }
    fn automatic(&self, request: &ParsedHttpData) -> bool {
        let ParsedHttpData {
            headers: request_headers,
            duplicates,
            ..
        } = request;
        // Static subprotocol selectors retain their literal meaning, even for base64 tokens.
        self.early_data.max == 0
            && self
                .matching_headers
                .as_ref()
                .is_none_or(|headers| !headers.contains_key(AUTO_EARLY_DATA_HEADER))
            && (request_headers
                .get(AUTO_EARLY_DATA_HEADER)
                .is_some_and(|value| !value.is_empty())
                || duplicates.contains(AUTO_EARLY_DATA_HEADER))
    }
    fn early_settings(
        &self,
        request: &ParsedHttpData,
        candidates: &[&Self],
    ) -> io::Result<EarlyData> {
        let auto_early_data = self.automatic(request);
        if candidates.len() > 1
            && (auto_early_data || candidates.iter().any(|target| target.early_data.max > 0))
        {
            return Err(std::io::Error::other(
                "ambiguous WebSocket early data target",
            ));
        }

        Ok(if auto_early_data {
            EarlyData::new(AUTO_MAX_EARLY_DATA, Some(AUTO_EARLY_DATA_HEADER))
        } else {
            self.early_data.clone()
        })
    }
    fn encoded<'a>(
        &self,
        request: &'a ParsedHttpData,
        request_path: &'a str,
        early_data: &EarlyData,
    ) -> io::Result<&'a str> {
        let request_headers = &request.headers;
        let matching_path = &self.matching_path;
        let encoded = if early_data.max == 0 {
            ""
        } else if let Some(header) = &early_data.header {
            request_headers
                .get(header)
                .map(String::as_str)
                .unwrap_or("")
        } else {
            let path = matching_path.as_deref().ok_or_else(|| {
                std::io::Error::other("WebSocket path early data requires matching_path")
            })?;
            request_path
                .strip_prefix(path)
                .ok_or_else(|| std::io::Error::other("invalid WebSocket early data path"))?
        };
        Ok(encoded)
    }
    fn conflicts(&self, name: &str, early_data: &EarlyData) -> bool {
        early_data.header.as_deref() == Some(name)
            || reserved(name)
            || self
                .matching_headers
                .as_ref()
                .is_some_and(|headers| headers.contains_key(name))
    }
    fn upgrade(
        &self,
        request: &ParsedHttpData,
        path: &str,
        early_data: &EarlyData,
        key: String,
    ) -> io::Result<Upgrade> {
        let encoded = self.encoded(request, path, early_data)?;
        self.check_duplicates(request, early_data)?;

        let prefix = early_data.decode(encoded)?;
        let protocol_response = if early_data.header.as_deref() == Some("sec-websocket-protocol")
            && !prefix.is_empty()
        {
            format!("Sec-WebSocket-Protocol: {encoded}\r\n")
        } else {
            String::new()
        };

        Ok(Upgrade {
            prefix,
            accept: create_websocket_key_response(key),
            protocol_response,
        })
    }
    fn check_duplicates(&self, request: &ParsedHttpData, early_data: &EarlyData) -> io::Result<()> {
        if early_data.max > 0
            && request
                .duplicates
                .iter()
                .any(|name| self.conflicts(name, early_data))
        {
            return Err(std::io::Error::other(
                "duplicate WebSocket handshake header",
            ));
        }
        Ok(())
    }
}
fn reserved(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "connection"
            | "upgrade"
            | "sec-websocket-key"
            | "sec-websocket-version"
            | "content-length"
            | "transfer-encoding"
    )
}

struct Upgrade {
    prefix: Vec<u8>,
    accept: String,
    protocol_response: String,
}
impl Upgrade {
    async fn respond(&self, server_stream: &mut Box<dyn AsyncStream>) -> io::Result<()> {
        let http_response = format!(
            concat!(
                "HTTP/1.1 101 Switching Protocols\r\n",
                "Upgrade: websocket\r\n",
                "Connection: Upgrade\r\n",
                "Sec-WebSocket-Accept: {}\r\n",
                "{}",
                "\r\n"
            ),
            self.accept, self.protocol_response,
        );
        server_stream.write_all(http_response.as_bytes()).await?;
        // Clients wait for the 101 before sending frames, and inner handlers read first.
        server_stream.flush().await
    }

    fn wrap(
        self,
        server_stream: Box<dyn AsyncStream>,
        target: &WebsocketServerTarget,
        stream_reader: StreamReader,
    ) -> Box<dyn AsyncStream> {
        let prefix = self.prefix;
        let websocket_stream = WebsocketStream::new(
            server_stream,
            false,
            target.ping_type.clone(),
            stream_reader.unparsed_data(),
        );
        if prefix.is_empty() {
            Box::new(websocket_stream)
        } else {
            Box::new(PrependStream::new(
                websocket_stream,
                Some(prefix.into_boxed_slice()),
            ))
        }
    }
}
