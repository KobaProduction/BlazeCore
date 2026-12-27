use super::*;
use std::pin::Pin;
use std::task::{Context, Poll};

#[derive(Debug, PartialEq)]
enum WriteEvent {
    Data(Vec<u8>),
    Flush,
}

struct RecordingWriter(Arc<SyncMutex<Vec<WriteEvent>>>);

impl AsyncWrite for RecordingWriter {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.0.lock().push(WriteEvent::Data(data.to_vec()));
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.0.lock().push(WriteEvent::Flush);
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
pub(super) async fn segments() {
    timeout(Duration::from_secs(5), async {
        for case in crate::anytls::anytls_padding::padding_write_cases() {
            check_case(case).await;
        }
    })
    .await
    .unwrap();
}
async fn check_case(case: crate::anytls::anytls_padding::PaddingWriteCase) {
    let sizes = case.sizes;
    let payload_len = case.payload.len();
    let padding = Arc::new(PaddingFactory::new(format!("stop=8\n1={sizes}").as_bytes()).unwrap());
    let (transport, _peer) = duplex(1);
    let session = framing_session(transport, padding);
    let events = Arc::new(SyncMutex::new(Vec::new()));
    *session.io.writer.lock().await = Box::new(RecordingWriter(events.clone()));
    let mut expected_events: Vec<_> = case.writes.into_iter().map(WriteEvent::Data).collect();
    expected_events.push(WriteEvent::Flush);
    session.write_with_padding(case.payload, 1).await.unwrap();
    assert_eq!(
        *events.lock(),
        expected_events,
        "sizes={sizes}, payload_len={payload_len}"
    );
}
