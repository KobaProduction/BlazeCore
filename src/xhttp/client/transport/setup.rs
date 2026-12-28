use super::*;
use crate::http2::transport::RecoveredError;
use crate::tcp::socket_connector_impl::NativeTcp;
use std::error::Error;

#[cfg(test)]
mod tests;

impl Client {
    pub(super) async fn first_hop_tls<'a>(
        &'a self,
        dialer: &'a Arc<dyn CarrierDialer>,
        download: Option<&'a Download>,
    ) -> io::Result<Option<NativeTcp<'a>>> {
        let alternate = download.and_then(|download| download.carrier.as_ref());
        let security = alternate.map_or(&self.security, |carrier| &carrier.security);
        if !matches!(security, Security::Tls { .. }) {
            return Ok(None);
        }
        let target = download.map(|download| &download.address);
        if let Some(socket) = alternate.and_then(|carrier| carrier.socket.as_ref()) {
            let resolver = dialer.native_socket_resolver()?;
            let endpoint = target.expect("alternate socket requires a download endpoint");
            return Ok(socket.get().await?.native_tcp(resolver, endpoint.into()));
        }
        Ok(dialer.native_tcp(target))
    }

    pub(super) async fn prepare_tcp(
        &self,
        raw: Io,
        download: Option<&Download>,
        version: XhttpVersion,
    ) -> io::Result<io::Result<Arc<Carrier>>> {
        let setup = async {
            let stream = self.wrap_tcp(raw, download, version).await?;
            self.start_tcp(stream, download, version).await
        };
        // Transport errors keep the address race open. A TLS or protocol rejection ends it.
        match setup.await {
            Err(error) if retryable(&error) => Err(error),
            result => Ok(result),
        }
    }

    pub(super) async fn start_tcp(
        &self,
        stream: Io,
        download: Option<&Download>,
        version: XhttpVersion,
    ) -> io::Result<Arc<Carrier>> {
        Carrier::tcp_with_keep_alive(
            stream,
            version,
            8192 + MAX_PADDING_BYTES as usize,
            self.config.limits.h2_client_windows(),
            self.keep_alive(download.is_some()),
        )
        .await
    }
}

fn retryable(error: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(
        transport_kind(error),
        UnexpectedEof
            | BrokenPipe
            | ConnectionReset
            | ConnectionAborted
            | TimedOut
            | WriteZero
            | NetworkUnreachable
            | HostUnreachable
            | ConnectionRefused
            | NetworkDown
            | NotConnected
    )
}

fn transport_kind(error: &io::Error) -> io::ErrorKind {
    let Some(cause) = error.get_ref() else {
        return error.kind();
    };
    if let Some(recovered) = cause.downcast_ref::<RecoveredError>()
        && let Some(original) = recovered
            .source()
            .and_then(|e| e.downcast_ref::<io::Error>())
    {
        return original.kind();
    }
    cause
        .downcast_ref::<h2::Error>()
        .and_then(h2::Error::get_io)
        .map_or(error.kind(), io::Error::kind)
}
