use super::*;
pub(super) async fn run_bidirectional_loop(
    connection: quinn::Connection,
    tcp_ingress: IngressService,
    pending: Vec<pre_auth::BiReader>,
    resources: &Arc<ResourceScope>,
) -> std::io::Result<()> {
    let mut tasks = JoinSet::new();
    let mut pending = pending.into_iter();
    loop {
        tokio::task::coop::consume_budget().await;
        let Some(reader) = next_reader(&connection, &mut tasks, &mut pending).await? else {
            return Ok(());
        };
        let Some(permit) = admit_stream(resources, tasks.len()) else {
            continue;
        };
        let ingress = tcp_ingress.for_stream();
        let conn = connection.clone();
        tasks.spawn(inherit_accounting(async move {
            let _permit = permit;
            handle_tcp(&conn, reader, ingress).await;
        }));
    }
}

fn admit_stream(
    resources: &ResourceScope,
    active: usize,
) -> Option<crate::resources::BudgetPermit> {
    if !stream_capacity(resources, active) {
        return None;
    }
    resources.try_stream()
}

async fn next_reader(
    connection: &quinn::Connection,
    tasks: &mut JoinSet<()>,
    pending: &mut impl Iterator<Item = pre_auth::BiReader>,
) -> io::Result<Option<pre_auth::BiReader>> {
    if let Some(reader) = pending.next() {
        return Ok(Some(reader));
    }
    let Some((send, recv)) = accept_stream(tasks, connection.accept_bi(), "bidirectional").await?
    else {
        return Ok(None);
    };
    let stream = pre_auth::BufferedBi::new(send, recv, connection.remote_address());
    Ok(Some(futures::future::ready(Ok(Some(stream))).boxed()))
}
async fn handle_tcp(
    conn: &quinn::Connection,
    reader: pre_auth::BiReader,
    tcp_ingress: IngressService,
) {
    let result = read_tcp(reader, tcp_ingress).await;
    match result {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            // Per official TUIC reference (handle_stream.rs:127-135),
            // header parsing errors close the connection
            error!("Error parsing TCP stream header, closing connection: {e}");
            conn.close(0u32.into(), b"");
        }
        Err(e) => {
            // TCP proxying errors are just logged (handle_task.rs:238-246)
            error!("Error processing TCP stream: {e}");
        }
    }
}
async fn read_tcp(reader: pre_auth::BiReader, tcp_ingress: IngressService) -> io::Result<()> {
    let Some(stream) = reader.await? else {
        return Ok(());
    };
    process_tcp_stream(tcp_ingress, stream.into_stream()).await
}
async fn read_address<R: tokio::io::AsyncRead + Unpin>(
    recv: &mut R,
    stream_reader: &mut StreamReader,
) -> std::io::Result<Option<NetLocation>> {
    let address_type = stream_reader.read_u8(recv).await?;
    let address = match address_type {
        0xff => return Ok(None),
        0 => read_host(recv, stream_reader).await?,
        1 => Address::Ipv4(Ipv4Addr::from(
            <[u8; 4]>::try_from(stream_reader.read_slice(recv, 4).await?).unwrap(),
        )),
        2 => Address::Ipv6(Ipv6Addr::from(
            <[u8; 16]>::try_from(stream_reader.read_slice(recv, 16).await?).unwrap(),
        )),
        _ => {
            return Err(packet::invalid(format!(
                "invalid address type: {address_type}"
            )));
        }
    };
    let port = stream_reader.read_u16_be(recv).await?;

    Ok(Some(NetLocation::new(address, port)))
}
async fn read_host<R: tokio::io::AsyncRead + Unpin>(
    recv: &mut R,
    stream_reader: &mut StreamReader,
) -> io::Result<Address> {
    let address_len = stream_reader.read_u8(recv).await? as usize;
    let address_bytes = stream_reader.read_slice(recv, address_len).await?;
    let address_str = str::from_utf8(address_bytes).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid address: {e}"),
        )
    })?;
    // Although this is supposed to be a hostname, some clients will pass
    // ipv4 and ipv6 addresses as well, so parse it rather than directly
    // using Address:Hostname enum.
    crate::address::parse_address(address_str)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e.to_string()))
}
async fn process_tcp_stream(
    tcp_ingress: IngressService,
    mut stream: Box<dyn AsyncStream>,
) -> std::io::Result<()> {
    let mut stream_reader = StreamReader::new_with_buffer_size(1024);
    validate_header(&mut stream, &mut stream_reader).await?;
    let remote_location = read_address(&mut stream, &mut stream_reader)
        .await?
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "empty address"))?;

    relay_tcp_stream(
        stream,
        remote_location,
        stream_reader.into_unparsed_data(),
        tcp_ingress,
    )
    .await
}
async fn validate_header(
    stream: &mut Box<dyn AsyncStream>,
    stream_reader: &mut StreamReader,
) -> io::Result<()> {
    let tuic_version = stream_reader.read_u8(stream).await?;
    if tuic_version != 5 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid tuic version: {tuic_version}"),
        ));
    }
    let command_type = stream_reader.read_u8(stream).await?;
    if command_type != COMMAND_TYPE_CONNECT {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("invalid command type: {command_type}"),
        ));
    }
    Ok(())
}
async fn relay_tcp_stream(
    server_stream: Box<dyn AsyncStream>,
    remote_location: NetLocation,
    initial_data: Vec<u8>,
    tcp_ingress: IngressService,
) -> std::io::Result<()> {
    let established = native_quic::setup(
        tcp_ingress,
        server_stream,
        &remote_location,
        initial_data,
        Reply::Tuic,
    )
    .await?;
    let Some(streams) = established else {
        return Ok(());
    };
    relay(streams).await
}
async fn relay(
    Established {
        inbound: mut server_stream,
        outbound: mut client_stream,
        ..
    }: Established,
) -> io::Result<()> {
    // Use 32KB buffers to match reference implementations
    let copy_result = copy_bidirectional_with_sizes(
        &mut server_stream,
        &mut client_stream,
        false, // no need to flush since it's QUIC
        false,
        32768,
        32768,
    )
    .await;

    crate::util::shutdown_stream_pair(&mut server_stream, &mut client_stream).await;

    copy_result?;
    Ok(())
}
#[cfg(test)]
mod tests;
