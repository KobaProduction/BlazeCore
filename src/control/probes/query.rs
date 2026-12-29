use super::*;
fn bad() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid delay test query")
}
fn destination(query: &HashMap<String, String>) -> io::Result<url::Url> {
    let raw = query.get("url").ok_or_else(bad)?;
    if raw.len() > 2048 {
        return Err(bad());
    }
    let url = url::Url::parse(raw).map_err(|_| bad())?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(bad());
    }
    Ok(url)
}
fn timeout(query: &HashMap<String, String>, group: bool) -> io::Result<Duration> {
    let timeout: u64 = query
        .get("timeout")
        .ok_or_else(bad)?
        .parse()
        .map_err(|_| bad())?;
    if timeout == 0 || timeout > if group { 60_000 } else { 32_767 } {
        return Err(bad());
    }
    Ok(Duration::from_millis(timeout))
}
fn expected(query: &HashMap<String, String>) -> io::Result<Vec<(u16, u16)>> {
    let mut expected = Vec::new();
    if let Some(value) = query
        .get("expected")
        .filter(|value| !value.trim().is_empty() && value.trim() != "*")
    {
        for part in value.split([',', '/']) {
            let (start, end) = part.split_once('-').unwrap_or((part, part));
            let start: u16 = start.trim().parse().map_err(|_| bad())?;
            let end: u16 = end.trim().parse().map_err(|_| bad())?;
            if start < 100 || end > 599 || start > end {
                return Err(bad());
            }
            expected.push((start, end));
        }
    }
    Ok(expected)
}
impl ProbeQuery {
    pub(crate) fn into_ranges(self) -> Vec<(u16, u16)> {
        self.expected
    }

    pub(super) fn key(&self) -> ProbeKey<'_> {
        ProbeKey {
            url: self.url.as_str(),
            filtered: !self.expected.is_empty(),
        }
    }

    pub(crate) fn validate_automatic_target(&self) -> io::Result<()> {
        let denied = match self.url.host() {
            Some(url::Host::Ipv4(ip)) => forbidden(ip.into()),
            Some(url::Host::Ipv6(ip)) => forbidden(ip.into()),
            _ => false,
        };
        if denied {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "automatic probe URL is denied by probe destination policy",
            ));
        }
        Ok(())
    }

    pub fn parse(query: &HashMap<String, String>, group: bool) -> io::Result<Self> {
        Ok(Self {
            url: destination(query)?,
            timeout: timeout(query, group)?,
            expected: expected(query)?,
        })
    }
}
