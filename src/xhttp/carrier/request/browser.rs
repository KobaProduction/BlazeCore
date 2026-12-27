use super::*;
use crate::xhttp::browser::{Bridge, Worker};
impl Exchange<'_> {
    pub(super) async fn browser_request(
        mut self,
        bridge: &Bridge,
        request: Request<Body>,
    ) -> io::Result<Response<Reader>> {
        let tasks = self.tasks;
        let timeouts = self.timeouts;
        let timeout = timeouts.upload_idle.unwrap_or(timeouts.headers);
        let handshake = browser_handshake(bridge, request, &mut self.upload);
        let mut worker = tokio::select! {
            _result = tokio::time::timeout(timeout, handshake) => _result??,
            _ = tasks.cancel.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
        };
        if self.upload.is_some() {
            tokio::select! {
                _result = tokio::time::timeout(timeouts.headers, worker.expect_ok()) => _result??,
                _ = tasks.cancel.cancelled() => return Err(io::ErrorKind::ConnectionAborted.into()),
            }
            self.writer.shutdown().await?;
        } else {
            tasks.spawn(browser_download(worker, self.writer));
        }
        Ok(Response::new(self.reader))
    }
}
async fn browser_handshake(
    bridge: &Bridge,
    request: Request<Body>,
    upload: &mut Option<Upload>,
) -> io::Result<Worker> {
    let (parts, body) = request.into_parts();
    let mut worker = bridge.dial(&parts, upload.is_none()).await?;
    if let Some(upload) = upload.as_mut() {
        worker.send_packet(browser_packet_data(body)?).await?;
        upload.finish();
    }
    Ok::<_, io::Error>(worker)
}
async fn browser_download(mut worker: Worker, mut writer: Writer) {
    let closed = writer.closed();
    tokio::pin!(closed);
    let result: io::Result<()> = async {
        while let Some(bytes) = tokio::select! {
            _result = worker.read() => _result?,
            _ = &mut closed => return Ok(()),
        } {
            writer.write_all(&bytes).await?;
        }
        writer.shutdown().await
    }
    .await;
    if let Err(error) = result {
        writer.fail(error).await;
    }
}
fn browser_packet_data(body: Body) -> io::Result<Bytes> {
    match body {
        Body::Empty => Ok(Bytes::new()),
        Body::Chunks(mut chunks) if chunks.len() == 1 => Ok(chunks.pop_front().unwrap()),
        Body::Chunks(chunks) => {
            let mut data = Vec::with_capacity(chunks.iter().map(Bytes::len).sum());
            for chunk in chunks {
                data.extend_from_slice(&chunk);
            }
            Ok(Bytes::from(data))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "XHTTP Browser Dialer supports packet-up",
        )),
    }
}
