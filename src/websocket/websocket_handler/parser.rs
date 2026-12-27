use super::*;

#[derive(Default)]
struct Head {
    first_line: Option<String>,
    // Keep randomized hashing for unvalidated user data.
    headers: HashMap<String, String>,
    duplicates: HashSet<String>,
    total: usize,
    line_count: usize,
}

impl Head {
    fn append(&mut self, line: &str) -> std::io::Result<bool> {
        if !self.has_content(line)? {
            return Ok(false);
        }
        if line.len() >= MAX_LINE {
            return Err(std::io::Error::other("http request line is too long"));
        }
        if self.first_line.is_none() {
            self.first_line = Some(line.to_owned());
        } else {
            self.header(line)?;
        }
        self.line_count += 1;
        if self.line_count >= MAX_HTTP_LINES {
            return Err(std::io::Error::other("http request is too long"));
        }
        Ok(true)
    }

    fn has_content(&mut self, line: &str) -> std::io::Result<bool> {
        self.total += line.len() + 2;
        if self.total > MAX_HTTP {
            return Err(std::io::Error::other("http header block is too long"));
        }
        Ok(!line.is_empty())
    }
    fn header(&mut self, line: &str) -> std::io::Result<()> {
        let Self {
            headers,
            duplicates,
            ..
        } = self;
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| std::io::Error::other("invalid http header line"))?;
        let header_key = name.trim().to_lowercase();
        let header_value = value.trim().to_string();
        if let Some(previous) = headers.get_mut(&header_key) {
            duplicates.insert(header_key.clone());
            check_repeat(&header_key)?;
            previous.push_str(", ");
            previous.push_str(&header_value);
        } else {
            headers.insert(header_key, header_value);
        }
        Ok(())
    }
}
fn check_repeat(header_key: &str) -> std::io::Result<()> {
    if matches!(
        header_key,
        "host" | "sec-websocket-key" | "sec-websocket-version"
    ) {
        return Err(std::io::Error::other(
            "duplicate WebSocket handshake header",
        ));
    }
    Ok(())
}
impl ParsedHttpData {
    pub(super) async fn parse(stream: &mut Box<dyn AsyncStream>) -> std::io::Result<Self> {
        let mut head = Head::default();
        let mut stream_reader = StreamReader::new();
        loop {
            let line = stream_reader.read_line(stream).await?;
            if !head.append(line)? {
                break;
            }
        }
        let first_line = head
            .first_line
            .ok_or_else(|| std::io::Error::other("empty http request"))?;

        Ok(Self {
            first_line,
            headers: head.headers,
            stream_reader,
            duplicates: head.duplicates,
        })
    }
}
