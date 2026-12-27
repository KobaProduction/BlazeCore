use super::*;
impl HttpHeadFields {
    pub(crate) fn write_position_in(&self, prefix: &[u8], marker: HostnameMarker) -> Option<usize> {
        if let Some(index) = marker.dns_label_index() {
            let hostname = &self.host.as_ref()?.domain;
            let label = index.range(prefix.get(hostname.clone())?)?;
            return marker.dns_label_offset(
                hostname.start + label.start..hostname.start + label.end,
                self.head_end,
            );
        }
        self.write_position(marker)
    }

    pub(super) fn write_position(&self, marker: HostnameMarker) -> Option<usize> {
        let host = self
            .host
            .as_ref()
            .map(|host| (host.domain.clone(), host.name.start));
        marker.http_offset(
            self.method_end,
            self.request_target.clone(),
            host,
            self.head_end,
        )
    }

    pub(crate) fn parts_mut<'a>(&self, prefix: &'a mut [u8]) -> Option<[&'a mut [u8]; 2]> {
        let host = self.host.as_ref()?;
        prefix
            .get_disjoint_mut([host.name.clone(), host.domain.clone()])
            .ok()
    }

    pub(crate) fn trim_ows(&mut self, prefix: &mut Vec<u8>) {
        let Some(host) = &mut self.host else {
            return;
        };
        let Some((leading, trailing)) = host.outer_ows_lengths(prefix, self.head_end) else {
            return;
        };
        if leading == 0 && trailing == 0 {
            return;
        }

        let authority_start = host.domain.start - leading;
        let authority_end = host.authority_end - leading;
        let removed = leading + trailing;
        prefix.copy_within(host.domain.start..host.authority_end, authority_start);
        prefix.copy_within(host.authority_end + trailing.., authority_end);
        prefix.truncate(prefix.len() - removed);
        host.domain = authority_start..host.domain.end - leading;
        host.authority_end = authority_end;
        self.head_end -= removed;
    }

    pub(crate) fn move_host_space_to_user_agent(&mut self, prefix: &mut [u8]) -> bool {
        let Some(host) = &mut self.host else {
            return false;
        };
        let space = host.name.end + 1;
        if prefix.get(host.name.end..=space) != Some(b": ".as_slice())
            || host.outer_ows_lengths(prefix, self.head_end).is_none()
        {
            return false;
        }
        let Some(user_agent_end) = prefix
            .get(..self.head_end)
            .and_then(unique_user_agent_line_end)
        else {
            return false;
        };
        host.move_space(prefix, space, user_agent_end)
    }
    pub(crate) fn add_host_trailing_tab(&mut self, prefix: &mut Vec<u8>) -> bool {
        let Some(host) = &self.host else {
            return false;
        };
        let Some((_, trailing)) = host.outer_ows_lengths(prefix, self.head_end) else {
            return false;
        };
        let offset = host.authority_end + trailing;
        let Some(inserted) = insert_head_space(prefix, self.head_end, offset, 1) else {
            return false;
        };
        inserted[0] = b'\t';
        self.head_end += 1;
        true
    }

    pub(crate) fn add_host_trailing_dot(&mut self, prefix: &mut Vec<u8>) -> bool {
        let Some(host) = &mut self.host else {
            return false;
        };
        if !host.can_dot
            || prefix.get(host.domain.clone()).is_none_or(|domain| {
                domain.is_empty() || domain.ends_with(b".") || !has_dns_spelling(domain)
            })
            || host.outer_ows_lengths(prefix, self.head_end).is_none()
        {
            return false;
        }
        let Some(inserted) = insert_head_space(prefix, self.head_end, host.domain.end, 1) else {
            return false;
        };
        inserted[0] = b'.';
        host.domain.end += 1;
        host.authority_end += 1;
        self.head_end += 1;
        true
    }

    pub(crate) fn pad_host(&mut self, prefix: &mut Vec<u8>, padding: HttpHostPadding) -> bool {
        let Some(host) = &mut self.host else {
            return false;
        };
        let Some(added) = host.insert_padding(prefix, self.head_end, padding) else {
            return false;
        };
        self.head_end += added;
        true
    }
}
impl HttpHostFields {
    fn move_space(&mut self, prefix: &mut [u8], space: usize, user_agent_end: usize) -> bool {
        match space.cmp(&user_agent_end) {
            std::cmp::Ordering::Less => {
                prefix.copy_within(space + 1..user_agent_end, space);
                prefix[user_agent_end - 1] = b' ';
                self.domain = self.domain.start - 1..self.domain.end - 1;
                self.authority_end -= 1;
            }
            std::cmp::Ordering::Greater => {
                prefix.copy_within(user_agent_end..space, user_agent_end + 1);
                prefix[user_agent_end] = b' ';
                self.name = self.name.start + 1..self.name.end + 1;
            }
            std::cmp::Ordering::Equal => return false,
        }
        true
    }
    fn insert_padding(
        &mut self,
        prefix: &mut Vec<u8>,
        head_end: usize,
        padding: HttpHostPadding,
    ) -> Option<usize> {
        const FIELD: &[u8] = b"X-Padding: ";
        const END: &[u8] = b"\r\n";
        let value_len = usize::from(padding.bytes());
        let added = FIELD.len() + value_len + END.len();
        let start = self.name.start;
        if !self.can_pad
            || !prefix
                .get(..start)
                .is_some_and(|before| before.ends_with(END))
            || self.outer_ows_lengths(prefix, head_end).is_none()
        {
            return None;
        }
        let inserted = insert_head_space(prefix, head_end, start, added)?;
        Self::write_padding(inserted, value_len, FIELD, END);
        self.shift(added);
        Some(added)
    }
    fn write_padding(inserted: &mut [u8], value_len: usize, field_name: &[u8], end: &[u8]) {
        let (field, rest) = inserted.split_at_mut(field_name.len());
        let (value, ending) = rest.split_at_mut(value_len);
        field.copy_from_slice(field_name);
        value.fill(b'0');
        ending.copy_from_slice(end);
    }
    fn shift(&mut self, added: usize) {
        self.name = self.name.start + added..self.name.end + added;
        self.domain = self.domain.start + added..self.domain.end + added;
        self.authority_end += added;
        self.can_pad = false;
    }
}
fn agent_value(field: &[u8]) -> Option<&[u8]> {
    const NAME: &[u8] = b"user-agent";
    let (name, rest) = field.split_at_checked(NAME.len())?;
    if !name.eq_ignore_ascii_case(NAME) {
        return None;
    }
    rest.strip_prefix(b":")
}
fn unique_user_agent_line_end(head: &[u8]) -> Option<usize> {
    const CRLF: &[u8] = b"\r\n";

    let mut lines = head.split_inclusive(|&byte| byte == b'\n');
    let mut start = lines.next()?.strip_suffix(CRLF)?.len() + CRLF.len();
    let mut user_agent_end = None;
    for line in lines {
        let field = line.strip_suffix(CRLF)?;
        if field.is_empty() {
            return user_agent_end.filter(|_| start + line.len() == head.len());
        }
        if let Some(value) = agent_value(field) {
            if value.trim_ascii().is_empty() || user_agent_end.is_some() {
                return None;
            }
            user_agent_end = Some(start + field.len());
        }
        start += line.len();
    }
    None
}

fn insert_head_space(
    prefix: &mut Vec<u8>,
    head_end: usize,
    start: usize,
    added: usize,
) -> Option<&mut [u8]> {
    let old_len = prefix.len();
    if start > head_end
        || head_end > old_len
        || head_end.checked_add(added)? > TcpInspectionLimit::MAX_BYTES as usize
    {
        return None;
    }
    prefix.try_reserve_exact(added).ok()?;
    let end = start + added;
    prefix.resize(old_len + added, 0);
    prefix.copy_within(start..old_len, end);
    Some(&mut prefix[start..end])
}

impl HttpHostFields {
    fn outer_ows_lengths(&self, prefix: &[u8], head_end: usize) -> Option<(usize, usize)> {
        let leading = prefix
            .get(self.name.end..self.domain.start)?
            .strip_prefix(b":")?;
        if !leading.iter().all(is_ows) {
            return None;
        }
        let tail = prefix.get(self.authority_end..head_end)?;
        let trailing = tail.iter().take_while(|byte| is_ows(byte)).count();
        tail[trailing..]
            .starts_with(b"\r\n")
            .then_some((leading.len(), trailing))
    }
}

fn is_ows(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t')
}
