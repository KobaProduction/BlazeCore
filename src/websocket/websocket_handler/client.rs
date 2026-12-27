use super::*;
impl ClientHandshake {
    pub async fn upgrade(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        early: &[u8],
    ) -> std::io::Result<WebsocketStream> {
        let encoded = URL_SAFE_NO_PAD.encode(early);
        let websocket_key = create_websocket_key();
        let request = self.request(&encoded, &websocket_key);
        client_stream.write_all(request.as_bytes()).await?;
        client_stream.flush().await?;
        let response = ParsedHttpData::parse(&mut client_stream).await?;
        response.check_status()?;
        self.validate_headers(&response, &encoded, websocket_key)?;

        Ok(WebsocketStream::new(
            client_stream,
            true,
            self.ping_type.clone(),
            response.stream_reader.unparsed_data(),
        ))
    }
    fn request(&self, encoded: &str, websocket_key: &str) -> String {
        let request_path = self.matching_path.as_deref().unwrap_or("/");
        let mut http_request = String::with_capacity(1024);
        http_request.push_str("GET ");
        http_request.push_str(request_path);
        if self.early_data.path_mode() {
            http_request.push_str(encoded);
        }
        http_request.push_str(" HTTP/1.1\r\n");
        http_request.push_str(concat!("Connection: Upgrade\r\n", "Upgrade: websocket\r\n",));
        self.write_headers(&mut http_request, encoded);
        http_request.push_str(concat!(
            "Sec-WebSocket-Version: 13\r\n",
            "Sec-WebSocket-Key: "
        ));
        http_request.push_str(websocket_key);
        http_request.push_str("\r\n\r\n");
        http_request
    }
    fn write_headers(&self, http_request: &mut String, encoded: &str) {
        if !self.has_host() {
            http_request.push_str("Host: ");
            http_request.push_str(&self.authority);
            http_request.push_str("\r\n");
        }
        if let Some(headers) = &self.matching_headers {
            for (name, value) in headers {
                append_header(http_request, name, value);
            }
        }
        if !encoded.is_empty()
            && let Some(header) = &self.early_data.header
        {
            append_header(http_request, header, encoded);
        }
    }
    fn has_host(&self) -> bool {
        self.matching_headers
            .as_ref()
            .is_some_and(|headers| headers.keys().any(|key| key.eq_ignore_ascii_case("host")))
    }
    fn validate_headers(
        &self,
        response: &ParsedHttpData,
        encoded: &str,
        websocket_key: String,
    ) -> std::io::Result<()> {
        let response_headers = &response.headers;
        if !encoded.is_empty()
            && self.early_data.header.as_deref() == Some("sec-websocket-protocol")
            && response_headers
                .get("sec-websocket-protocol")
                .is_some_and(|value| value != encoded)
        {
            return Err(std::io::Error::other("unexpected WebSocket subprotocol"));
        }

        let websocket_key_response = response_headers
            .get("sec-websocket-accept")
            .ok_or_else(|| std::io::Error::other("missing websocket key response header"))?;

        let expected_key_response = create_websocket_key_response(websocket_key);
        if websocket_key_response != &expected_key_response {
            return Err(std::io::Error::other("incorrect websocket key response"));
        }
        Ok(())
    }
}
fn append_header(output: &mut String, name: &str, value: &str) {
    output.push_str(name);
    output.push_str(": ");
    output.push_str(value);
    output.push_str("\r\n");
}
impl ParsedHttpData {
    fn check_status(&self) -> std::io::Result<()> {
        let mut status = self.first_line.split_whitespace();
        if !matches!(status.next(), Some("HTTP/1.1" | "HTTP/1.0")) || status.next() != Some("101") {
            return Err(std::io::Error::other("Bad websocket response status"));
        }
        self.check_upgrade_headers()
    }
    fn check_upgrade_headers(&self) -> std::io::Result<()> {
        let response_headers = &self.headers;
        let duplicates = &self.duplicates;
        if !has_token(response_headers, "upgrade", "websocket") {
            return Err(std::io::Error::other(
                "missing or invalid WebSocket Upgrade header",
            ));
        }
        if !has_token(response_headers, "connection", "upgrade") {
            return Err(std::io::Error::other(
                "missing or invalid WebSocket Connection header",
            ));
        }
        if duplicates.contains("sec-websocket-accept")
            || duplicates.contains("sec-websocket-protocol")
        {
            return Err(std::io::Error::other("duplicate WebSocket response header"));
        }
        Ok(())
    }
}
