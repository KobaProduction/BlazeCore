use super::*;
impl XudpMessageStream {
    fn response(
        &self,
        session_id: MessageSessionId,
        target: &NetLocation,
    ) -> Option<FrameMetadata> {
        let Some(route) = self.routes.get(&session_id) else {
            log::debug!(
                "[XUDP SESSION WRITE] Discarding response for closed route {}",
                session_id
            );
            return None;
        };
        let wire_session_id = route.wire_session_id;
        let target_location = route.original_destination.clone();

        log::debug!(
            "[XUDP SESSION WRITE] Using original destination {} for session {} (response came from {})",
            target_location,
            wire_session_id,
            target
        );
        Some(response_frame(wire_session_id, target_location))
    }
    fn queue(&mut self, metadata: FrameMetadata, buf: &[u8]) -> std::io::Result<()> {
        log::debug!(
            "[XUDP SESSION WRITE] Encoding {:?} frame: session_id={}, target={}, data_len={}",
            SessionStatus::Keep,
            metadata.session_id,
            metadata.target.as_ref().unwrap(),
            buf.len()
        );

        // Encode metadata
        metadata.encode(&mut self.write_buffer)?;

        // Write data length
        self.write_buffer.put_u16(buf.len() as u16);

        // Write data
        self.write_buffer.extend_from_slice(buf);

        Ok(())
    }
}
impl AsyncWriteSessionMessage for XudpMessageStream {
    fn poll_write_session_message(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        session_id: MessageSessionId,
        buf: &[u8],
        target: &NetLocation,
    ) -> Poll<std::io::Result<()>> {
        // This is the reverse direction: UDP response from internet → XUDP client
        // Use original destination (may be hostname) in response frame, NOT resolved IP

        log::debug!(
            "[XUDP SESSION WRITE] Writing {} bytes for session {} from source {}",
            buf.len(),
            session_id,
            target
        );

        // Flush any pending write buffer first
        if !self.write_buffer.is_empty() {
            ready!(self.as_mut().poll_flush_message(cx))?;
        }

        if let Some(metadata) = self.response(session_id, target) {
            self.queue(metadata, buf)?;
        }
        Poll::Ready(Ok(()))
    }
}

fn response_frame(wire_session_id: u16, target_location: NetLocation) -> FrameMetadata {
    FrameMetadata {
        session_id: wire_session_id,
        status: SessionStatus::Keep,
        option: FrameOption::new().with_data(),
        target: Some(target_location),
        network: Some(TargetNetwork::Udp),
    }
}
