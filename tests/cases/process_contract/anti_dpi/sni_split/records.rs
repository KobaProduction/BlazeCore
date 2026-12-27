use super::*;

fn check_hello(
    (hello, lengths): (&[u8], &[usize]),
    enable_sni: bool,
    max_record_payload: Option<usize>,
    markers: &[ExpectedCut],
    first_record_offsets: &[usize],
) -> usize {
    let name_offset = sni_hostname_offset(hello);
    assert_eq!(name_offset.is_some(), enable_sni);
    let record_size = max_record_payload.unwrap_or(hello.len());
    let mut boundaries: Vec<_> = (record_size..hello.len()).step_by(record_size).collect();
    boundaries.extend(
        first_record_offsets
            .iter()
            .copied()
            .filter(|&n| n < record_size),
    );
    let added_later = add_marker_cuts(hello, markers, name_offset, record_size, &mut boundaries);
    verify_boundaries(boundaries, hello, lengths);
    added_later
}

pub(super) async fn observe_hello(
    gateway: &TcpListener,
    origin: SocketAddr,
    enable_sni: bool,
    (max_record_payload, markers): (Option<usize>, &[ExpectedCut]),
    (first_record_offsets, first_record_minor): (&[usize], Option<u8>),
) -> usize {
    let (mut client, _) = gateway.accept().await.unwrap();
    let mut server = TcpStream::connect(origin).await.unwrap();
    let profile = (first_record_minor, max_record_payload);
    let (hello, lengths) = collect_records(&mut client, &mut server, profile).await;
    let split = check_hello(
        (&hello, &lengths),
        enable_sni,
        max_record_payload,
        markers,
        first_record_offsets,
    );
    tokio::io::copy_bidirectional(&mut client, &mut server)
        .await
        .unwrap();
    split
}

async fn collect_records(
    client: &mut tokio::net::TcpStream,
    server: &mut tokio::net::TcpStream,
    profile: (Option<u8>, Option<usize>),
) -> (Vec<u8>, Vec<usize>) {
    let mut hello = Vec::new();
    let mut lengths = Vec::new();
    loop {
        let mut header = [0; 5];
        client.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..2], &[22, 3]);
        check_minor(profile, hello.len(), lengths.len(), header);
        forward_record(client, server, &mut hello, &mut lengths, header).await;
        if hello_length(&hello).is_some_and(|size| hello.len() >= size) {
            break;
        }
    }
    (hello, lengths)
}

fn verify_boundaries(mut boundaries: Vec<usize>, hello: &[u8], lengths: &[usize]) {
    boundaries.push(hello.len());
    boundaries.sort_unstable();
    let actual: Vec<_> = lengths
        .iter()
        .scan(0, |total, length| {
            *total += length;
            Some(*total)
        })
        .collect();
    assert_eq!(actual, boundaries);
}

fn add_marker_cuts(
    hello: &[u8],
    markers: &[ExpectedCut],
    name_offset: Option<usize>,
    record_size: usize,
    boundaries: &mut Vec<usize>,
) -> usize {
    let mut added_later = 0;
    for &marker in markers {
        if let ExpectedCut::ClientHelloChunks {
            step,
            first_omitted,
        } = marker
        {
            added_later += append_expected_chunk_cuts(
                boundaries,
                hello.len(),
                record_size,
                step,
                first_omitted,
            );
            continue;
        }
        let position = marker_position(marker, hello, name_offset);
        added_later += insert_cut(position, hello.len(), record_size, boundaries);
    }
    added_later
}

fn marker_position(marker: ExpectedCut, hello: &[u8], name_offset: Option<usize>) -> Option<usize> {
    match marker {
        ExpectedCut::FromSni(offset) => {
            name_offset.and_then(|start| start.checked_add_signed(offset))
        }
        ExpectedCut::BeforeHelloEnd(offset) => {
            hello_length(hello).and_then(|end| end.checked_sub(offset))
        }
        ExpectedCut::FromCipherSuitesStart(offset) => {
            let (suites, _) = client_hello_vector_starts(hello);
            suites.checked_add_signed(offset)
        }
        ExpectedCut::FromExtensionsStart(offset) => {
            let (_, extensions) = client_hello_vector_starts(hello);
            extensions.checked_add_signed(offset)
        }

        extension => extension_position(extension, hello),
    }
}

fn extension_position(marker: ExpectedCut, hello: &[u8]) -> Option<usize> {
    match marker {
        ExpectedCut::FromExtensionStart(id, offset) => client_hello_extension_start(hello, id)
            .unwrap_or_else(|| panic!("expected extension {id} in the ClientHello fixture"))
            .checked_add_signed(offset),
        ExpectedCut::AbsentExtension(id) => {
            assert!(
                client_hello_extension_start(hello, id).is_none(),
                "unexpected extension {id} in the ClientHello fixture"
            );
            None
        }

        _ => unreachable!("non-extension marker"),
    }
}

async fn forward_record(
    client: &mut tokio::net::TcpStream,
    server: &mut tokio::net::TcpStream,
    hello: &mut Vec<u8>,
    lengths: &mut Vec<usize>,
    header: [u8; 5],
) {
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let start = hello.len();
    assert!(len > 0 && start + len <= 64 * 1024);
    hello.resize(start + len, 0);
    client.read_exact(&mut hello[start..]).await.unwrap();
    server.write_all(&header).await.unwrap();
    server.write_all(&hello[start..]).await.unwrap();
    lengths.push(len);
}

fn check_minor(
    (first_record_minor, max_record_payload): (Option<u8>, Option<usize>),
    hello_size: usize,
    index: usize,
    header: [u8; 5],
) {
    if let Some(first_minor) = first_record_minor {
        // Every piece of the first input record shares its version,
        // including pieces after a newly inserted boundary.
        let minor = if max_record_payload.is_none_or(|size| hello_size < size) {
            first_minor
        } else {
            TLS10_RECORD_MINOR
        };
        assert_eq!(header[2], minor, "ClientHello record {}", index);
    }
}

fn sni_hostname_offset(hello: &[u8]) -> Option<usize> {
    let name = PROTECTED.as_bytes();
    let name_len = u16::try_from(name.len()).unwrap();
    let mut extension = vec![0, 0];
    extension.extend_from_slice(&(name_len + 5).to_be_bytes());
    extension.extend_from_slice(&(name_len + 3).to_be_bytes());
    extension.push(0);
    extension.extend_from_slice(&name_len.to_be_bytes());
    let hostname_offset = extension.len();
    extension.extend_from_slice(name);
    hello
        .windows(extension.len())
        .position(|field| field == extension)
        .map(|start| start + hostname_offset)
}

fn hello_length(hello: &[u8]) -> Option<usize> {
    let &[1, hi, mid, lo] = hello.get(..4)? else {
        panic!("expected TLS ClientHello");
    };
    Some(4 + u32::from_be_bytes([0, hi, mid, lo]) as usize)
}

fn client_hello_vector_starts(hello: &[u8]) -> (usize, usize) {
    const SESSION_ID_LENGTH: usize = 4 + 2 + 32;
    let suite_length = SESSION_ID_LENGTH + 1 + usize::from(hello[SESSION_ID_LENGTH]);
    let suites = suite_length + 2;
    let suites_bytes = u16::from_be_bytes(hello[suite_length..suites].try_into().unwrap());
    let compression_length = suites + usize::from(suites_bytes);
    let extension_length = compression_length + 1 + usize::from(hello[compression_length]);
    (suites, extension_length + 2)
}

fn client_hello_extension_start(hello: &[u8], id: u16) -> Option<usize> {
    let (_, extensions) = client_hello_vector_starts(hello);
    let length = u16::from_be_bytes(hello[extensions - 2..extensions].try_into().unwrap());
    let end = extensions + usize::from(length);
    let mut offset = extensions;
    while offset < end {
        let [kind_hi, kind_lo, len_hi, len_lo] = hello[offset..offset + 4].try_into().unwrap();
        if u16::from_be_bytes([kind_hi, kind_lo]) == id {
            return Some(offset);
        }
        offset += 4 + usize::from(u16::from_be_bytes([len_hi, len_lo]));
    }
    assert_eq!(offset, end, "ClientHello extension vector length");
    None
}

fn append_expected_chunk_cuts(
    boundaries: &mut Vec<usize>,
    hello_len: usize,
    record_size: usize,
    step: usize,
    first_omitted: usize,
) -> usize {
    const MAX_NEW_CUTS: usize = 8;
    let mut candidates = (step..hello_len)
        .step_by(step)
        .filter(|offset| !offset.is_multiple_of(record_size));
    let selected: Vec<_> = candidates.by_ref().take(MAX_NEW_CUTS).collect();
    assert_eq!(selected.len(), MAX_NEW_CUTS);
    assert_eq!(candidates.next(), Some(first_omitted));
    boundaries.extend_from_slice(&selected);
    selected
        .into_iter()
        .filter(|&offset| offset > record_size)
        .count()
}

fn insert_cut(
    position: Option<usize>,
    hello_len: usize,
    record_size: usize,
    boundaries: &mut Vec<usize>,
) -> usize {
    if let Some(position) = position.filter(|position| (1..hello_len).contains(position))
        && !boundaries.contains(&position)
    {
        boundaries.push(position);
        return usize::from(position > record_size);
    }
    0
}
