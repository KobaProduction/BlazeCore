use super::*;
#[cfg(test)]
mod tests;
pub(super) async fn run_tcp_loop(
    connection: quinn::Connection,
    tcp_ingress: IngressService,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<()> {
    let mut tasks = JoinSet::new();
    while let Some((send_stream, recv_stream)) = next_stream(&connection, &mut tasks).await? {
        let Some(permit) = admit_stream(resources, tasks.len()) else {
            continue;
        };
        let tcp_ingress = tcp_ingress.for_stream();
        let peer = connection.remote_address();
        tasks.spawn(inherit_accounting(async move {
            let _permit = permit;
            if let Err(e) = process_tcp_stream(tcp_ingress, send_stream, recv_stream, peer).await {
                error!("Failed to process streams: {e}");
            }
        }));
    }
    Ok(())
}
fn admit_stream(
    resources: &ResourceScope,
    active: usize,
) -> Option<crate::resources::BudgetPermit> {
    let limit = resources.limits().max_streams_per_connection;
    if limit.is_some_and(|max| active >= max) {
        return None;
    }
    resources.try_stream()
}

async fn next_stream(
    connection: &quinn::Connection,
    tasks: &mut JoinSet<()>,
) -> io::Result<Option<(quinn::SendStream, quinn::RecvStream)>> {
    loop {
        consume_budget().await;
        let accepted = tokio::select! {
            _result = connection.accept_bi() => _result,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        return match accepted {
            Ok(stream) => Ok(Some(stream)),
            Err(
                quinn::ConnectionError::ApplicationClosed(_)
                | quinn::ConnectionError::ConnectionClosed(_),
            ) => Ok(None),
            Err(e) => Err(io::Error::other(format!(
                "failed to accept bidirectional stream: {e}"
            ))),
        };
    }
}
/// TCP request frame type constant from Hysteria2 protocol.
/// See: https://github.com/apernet/hysteria/blob/master/core/internal/protocol/proxy.go#L15
const FRAME_TYPE_TCP_REQUEST: u64 = 0x401;

async fn handle_tcp_header(
    recv: &mut (impl tokio::io::AsyncRead + Unpin),
) -> std::io::Result<(NetLocation, StreamReader)> {
    let mut stream_reader = StreamReader::new_with_buffer_size(8192);
    check_request(recv, &mut stream_reader).await?;
    let remote_location = read_destination(recv, &mut stream_reader).await?;
    let padding_len = read_varint(recv, &mut stream_reader).await?;
    if padding_len > 4096 {
        return Err(std::io::Error::other("invalid padding length"));
    }
    stream_reader.read_slice(recv, padding_len as usize).await?;

    Ok((remote_location, stream_reader))
}

async fn check_request(
    recv: &mut (impl tokio::io::AsyncRead + Unpin),
    stream_reader: &mut StreamReader,
) -> io::Result<()> {
    // Read the TCP request frame type as a QUIC varint per protocol spec.
    // The value 0x401 can be encoded in multiple valid ways (e.g., [0x44, 0x01] as 2-byte form).
    let tcp_request_id = read_varint(recv, stream_reader).await?;
    if tcp_request_id != FRAME_TYPE_TCP_REQUEST {
        return Err(std::io::Error::other(format!(
            "invalid tcp request id: expected {:#x}, got {:#x}",
            FRAME_TYPE_TCP_REQUEST, tcp_request_id
        )));
    }
    Ok(())
}
async fn read_destination(
    recv: &mut (impl tokio::io::AsyncRead + Unpin),
    stream_reader: &mut StreamReader,
) -> io::Result<NetLocation> {
    // max lengths from https://github.com/apernet/hysteria/blob/5520bcc405ee11a47c164c75bae5c40fc2b1d99d/core/internal/protocol/proxy.go#L19
    let address_len = read_varint(recv, stream_reader).await?;
    if address_len > 2048 {
        return Err(std::io::Error::other("invalid address length"));
    }
    let address_bytes = stream_reader.read_slice(recv, address_len as usize).await?;
    let address = std::str::from_utf8(address_bytes)
        .map_err(|e| std::io::Error::other(format!("invalid address encoding: {e}")))?;
    NetLocation::from_authority(address, None)
}
fn tcp_response(success: bool, message: &str) -> Vec<u8> {
    assert!(message.len() <= 2048);
    let mut response = vec![u8::from(!success)];
    response.extend_from_slice(&encode_varint(message.len() as u64).unwrap());
    response.extend_from_slice(message.as_bytes());
    let padding_len = rand::rng().random_range(0..=63);
    response.push(padding_len);
    let start = response.len();
    response.resize(start + padding_len as usize, 0);
    rand::rng().fill_bytes(&mut response[start..]);
    response
}

#[cfg(test)]
async fn complete_tcp_setup(
    server: &mut Box<dyn AsyncStream>,
    setup: impl std::future::Future<Output = std::io::Result<Option<TcpClientSetupResult>>>,
) -> std::io::Result<Option<Box<dyn AsyncStream>>> {
    finish_tcp_setup(server, timeout_stream_setup(setup).await, false).await
}

#[cfg(test)]
async fn finish_tcp_setup(
    server: &mut Box<dyn AsyncStream>,
    result: std::io::Result<Option<TcpClientSetupResult>>,
    success_sent: bool,
) -> std::io::Result<Option<Box<dyn AsyncStream>>> {
    match result {
        Ok(Some(mut setup)) => {
            let status = (!success_sent).then_some(tcp_response as native_quic::StatusFrame);
            native_quic::hysteria_prelude(server, &mut setup, status).await?;
            Ok(Some(setup.client_stream))
        }
        result => {
            if !success_sent {
                let kind = result
                    .as_ref()
                    .err()
                    .map_or(std::io::ErrorKind::PermissionDenied, std::io::Error::kind);
                native_quic::hysteria_failure(server, tcp_response, kind).await;
            }
            crate::util::shutdown_stream(server).await;
            result.map(|_| None)
        }
    }
}

async fn process_tcp_stream(
    tcp_ingress: IngressService,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    peer: std::net::SocketAddr,
) -> std::io::Result<()> {
    let (remote_location, stream_reader) =
        match timeout_stream_setup(handle_tcp_header(&mut recv)).await {
            Ok(res) => res,
            Err(e) => {
                crate::util::shutdown_stream(&mut send).await;
                return Err(e);
            }
        };

    relay_tcp_stream(
        Box::new(QuicStream::from(send, recv).with_peer(peer)),
        remote_location,
        stream_reader.into_unparsed_data(),
        tcp_ingress,
    )
    .await
}

async fn relay_tcp_stream(
    server_stream: Box<dyn AsyncStream>,
    remote_location: NetLocation,
    initial_data: Vec<u8>,
    tcp_ingress: IngressService,
) -> std::io::Result<()> {
    let Some(streams) = native_quic::setup(
        tcp_ingress,
        server_stream,
        &remote_location,
        initial_data,
        Reply::Hysteria2(tcp_response),
    )
    .await?
    else {
        return Ok(());
    };
    relay(streams).await
}
async fn relay(streams: Established) -> io::Result<()> {
    let Established {
        inbound,
        outbound: mut client_stream,
        prefix,
    } = streams;
    write_prefix(&mut client_stream, &prefix).await?;
    drop(prefix);
    copy(inbound, client_stream).await
}
async fn copy(
    mut server_stream: Box<dyn AsyncStream>,
    mut client_stream: Box<dyn AsyncStream>,
) -> io::Result<()> {
    // Use 32KB buffers to match hysteria2/sing-box reference implementations
    let copy_result = copy_bidirectional_with_sizes(
        &mut server_stream,
        &mut client_stream,
        // no need to flush even through we wrote this response since it's quic
        false,
        false,
        32768,
        32768,
    )
    .await;

    crate::util::shutdown_stream_pair(&mut server_stream, &mut client_stream).await;

    copy_result?;
    Ok(())
}
async fn write_prefix(client_stream: &mut Box<dyn AsyncStream>, prefix: &[u8]) -> io::Result<()> {
    if !prefix.is_empty() {
        timeout_stream_setup(async {
            write_all(client_stream, prefix).await?;
            client_stream.flush().await
        })
        .await?;
    }
    Ok(())
}
async fn read_varint(
    recv: &mut (impl tokio::io::AsyncRead + Unpin),
    stream_reader: &mut StreamReader,
) -> std::io::Result<u64> {
    let first_byte = stream_reader.read_u8(recv).await?;

    let length = first_byte >> 6;
    let mut value: u64 = (first_byte & 0b00111111) as u64;

    let num_bytes = 1usize << length;
    if num_bytes > 1 {
        let remaining_bytes = stream_reader.read_slice(recv, num_bytes - 1).await?;
        for byte in remaining_bytes {
            value <<= 8; // Shift left by 8 bits for each subsequent byte
            value |= *byte as u64; // Add the next byte
        }
    }

    Ok(value)
}
