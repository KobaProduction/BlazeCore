use super::*;
type Client = PrependStream<Box<dyn AsyncStream>>;
/// Return an owned fallback transfer after forwarding the ClientHello.
pub(super) fn start_forward_to_dest(
    client_stream: Box<dyn AsyncStream>,
    mut dest_stream: Box<dyn AsyncStream>,
    dest_records: Vec<Bytes>,
    remaining_data: Bytes,
    client_pending: Bytes,
) -> TcpServerSetupResult {
    TcpServerSetupResult::Session(Box::pin(async move {
        let mut client_stream = prepend(client_stream, client_pending);
        let result = relay(
            &mut client_stream,
            &mut dest_stream,
            &dest_records,
            &remaining_data,
        )
        .await;
        futures::join!(
            crate::util::shutdown_stream(&mut client_stream),
            crate::util::shutdown_stream(&mut dest_stream),
        );

        if let Err(e) = result {
            log::debug!("REALITY FALLBACK: Connection ended with error: {}", e);
        }
    }))
}

fn prepend(client_stream: Stream, client_pending: Bytes) -> Client {
    // Replay preread bytes through the bidirectional pump so a blocked client
    // write cannot prevent the destination's response from reaching the client.
    PrependStream::new(
        client_stream,
        (!client_pending.is_empty()).then(|| client_pending.to_vec().into_boxed_slice()),
    )
}
async fn relay(
    client_stream: &mut Client,
    dest_stream: &mut Box<dyn AsyncStream>,
    dest_records: &[Bytes],
    remaining_data: &Bytes,
) -> std::io::Result<()> {
    if !send_records(client_stream, dest_records).await
        || !send_remaining(client_stream, remaining_data).await
    {
        return Ok(());
    }
    log::debug!(
        "REALITY FALLBACK: Forwarded {} records + {} remaining bytes, starting bidirectional copy",
        dest_records.len(),
        remaining_data.len()
    );
    crate::copy_bidirectional::copy_bidirectional(
        client_stream,
        dest_stream,
        !remaining_data.is_empty(),
        false,
    )
    .await
    .map(|_| ())
}

async fn send_remaining(client_stream: &mut Client, remaining_data: &Bytes) -> bool {
    if !remaining_data.is_empty()
        && let Err(e) = write_all(client_stream, remaining_data).await
    {
        log::debug!("REALITY FALLBACK: Error forwarding remaining data: {}", e);
        return false;
    }
    true
}
async fn send_records(client_stream: &mut Client, dest_records: &[Bytes]) -> bool {
    for record in dest_records {
        if let Err(e) = write_all(client_stream, record).await {
            log::debug!("REALITY FALLBACK: Error forwarding record: {}", e);
            return false;
        }
        if let Err(e) = client_stream.flush().await {
            log::debug!("REALITY FALLBACK: Error flushing record: {}", e);
            return false;
        }
    }
    true
}
