use super::*;
/// Forward the connection to a fallback destination when VLESS authentication fails.
///
/// This makes the server indistinguishable from a legitimate server by transparently
/// proxying failed auth attempts to the configured fallback destination.
///
/// Used by both `VlessTcpServerHandler` and `setup_custom_tls_vision_vless_server_stream`.
pub(super) async fn vless_fallback_to_dest<S: AsyncStream + 'static>(
    client_stream: S,
    reader: StreamReader,
    fallback: &VlessFallback<'_>,
) -> std::io::Result<TcpServerSetupResult> {
    let unconsumed_data = reader.unparsed_data();
    let mut dest_stream = fallback.connect().await?;
    debug!(
        "VLESS FALLBACK: Connected to fallback, forwarding {} bytes",
        unconsumed_data.len()
    );

    if !unconsumed_data.is_empty() {
        write_all(&mut dest_stream, unconsumed_data).await?;
        dest_stream.flush().await?;
    }

    debug!("VLESS FALLBACK: Spawning bidirectional copy");

    // Return the transfer to the caller so cancellation owns the entire connection.
    Ok(TcpServerSetupResult::Session(Box::pin(async move {
        relay(client_stream, dest_stream).await
    })))
}
impl VlessFallback<'_> {
    async fn connect(&self) -> std::io::Result<Box<dyn AsyncStream>> {
        let &VlessFallback {
            address,
            resolver,
            egress,
        } = self;
        debug!("VLESS FALLBACK: Connecting to fallback: {}", address);
        let dest_addr = crate::resolver::resolve_single_address(resolver, address).await?;

        debug!("VLESS FALLBACK: Resolved {} to {}", address, dest_addr);

        let socket = egress.tcp_for(None, dest_addr)?;
        Ok(Box::new(socket.connect(dest_addr).await?))
    }
}
async fn relay<S: AsyncStream + 'static>(
    mut client_stream: S,
    mut dest_stream: Box<dyn AsyncStream>,
) {
    let result = crate::copy_bidirectional::copy_bidirectional(
        &mut client_stream,
        &mut *dest_stream,
        false, // client doesn't need initial flush
        false, // dest doesn't need initial flush
    )
    .await;

    futures::join!(
        crate::util::shutdown_stream(&mut client_stream),
        crate::util::shutdown_stream(&mut dest_stream),
    );

    if let Err(e) = result {
        debug!("VLESS FALLBACK: Connection ended: {}", e);
    } else {
        debug!("VLESS FALLBACK: Connection completed");
    }
}
