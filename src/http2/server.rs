use std::{io, sync::Arc, time::Duration};

use crate::inbound_access::{AccessSession, proxy::ProxyAuth};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use tokio::task::JoinSet;

use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
#[cfg(test)]
use crate::client_proxy_selector::ClientProxySelector;
use crate::resolver::Resolver;
use crate::resources::{Budget, ResourceScope};
use crate::tcp::ingress::{IngressCapability, IngressService};
mod ingress;

use super::stream::H2MultiStream;

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;

pub(crate) async fn serve(
    stream: Box<dyn AsyncStream>,
    auth_token: Option<ProxyAuth>,
    capability: impl Into<IngressCapability> + Send,
    resolver: Arc<dyn Resolver>,
    resources: &Arc<ResourceScope>,
) -> io::Result<()> {
    let service = capability.into().bind(resolver);
    let peer = stream.peer_addr();
    let limit = resources.limits().max_streams_per_connection;
    let budget = Arc::new(Budget::new(limit));
    let connection = handshake(stream, limit).await?;
    let session = Session {
        service,
        peer,
        budget,
        auth_token,
        resources,
        connection,
        tasks: JoinSet::new(),
        idle_deadline: idle_deadline(),
        shutdown_deadline: None,
        auth_failed: false,
    };
    session.run().await
}
type Connection = h2::server::Connection<Box<dyn AsyncStream>, Bytes>;
type Responder = h2::server::SendResponse<Bytes>;
async fn handshake(stream: Box<dyn AsyncStream>, limit: Option<usize>) -> io::Result<Connection> {
    crate::util::timeout_stream_setup(async {
        h2::server::Builder::new()
            .initial_window_size(super::STREAM_WINDOW)
            .initial_connection_window_size(super::CONNECTION_WINDOW)
            .max_frame_size(16 * 1024)
            .max_header_list_size(16 * 1024)
            .max_concurrent_streams(limit.unwrap_or(1024).min(u32::MAX as usize) as u32)
            .handshake(stream)
            .await
            .map_err(io::Error::other)
    })
    .await
}
struct Session<'a> {
    service: IngressService,
    peer: Option<std::net::SocketAddr>,
    budget: Arc<Budget>,
    auth_token: Option<ProxyAuth>,
    resources: &'a Arc<ResourceScope>,
    connection: Connection,
    tasks: JoinSet<()>,
    idle_deadline: tokio::time::Instant,
    shutdown_deadline: Option<tokio::time::Instant>,
    auth_failed: bool,
}
fn idle_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(60)
}
fn shutdown_deadline() -> tokio::time::Instant {
    tokio::time::Instant::now() + crate::util::SHUTDOWN_TIMEOUT
}
impl Session<'_> {
    async fn run(mut self) -> io::Result<()> {
        loop {
            let deadline = self.shutdown_deadline.unwrap_or(self.idle_deadline);
            tokio::select! {
            _=tokio::time::sleep_until(deadline),if self.tasks.is_empty()=>{
            if self.shutdown_deadline.is_some(){return Ok(())}
            self.shutdown();
            }
            _accepted=self.connection.accept()=>{
            let Some(result)=_accepted else{break};
            let (request,respond)=result.map_err(io::Error::other)?;
            self.accept(request,respond);
            }
            _=self.tasks.join_next(),if !self.tasks.is_empty()=>self.completed(),
            }
        }
        self.drain().await;
        Ok(())
    }
    fn shutdown(&mut self) {
        self.connection.graceful_shutdown();
        self.shutdown_deadline = Some(shutdown_deadline());
    }
    fn completed(&mut self) {
        if self.tasks.is_empty() {
            self.idle_deadline = idle_deadline();
            if self.shutdown_deadline.is_some() {
                self.shutdown_deadline = Some(shutdown_deadline());
            }
        }
    }
    fn accept(&mut self, mut request: Request<h2::RecvStream>, mut respond: Responder) {
        if let Some(peer) = self.peer {
            request.extensions_mut().insert(peer);
        }
        let admission = self
            .admit(&request)
            .and_then(|session| validate(&request).map(|target| (target, session)));
        match admission {
            Ok((target, session)) => self.spawn(request, respond, target, session),
            Err(status) => {
                let _ = reject(&mut respond, status);
                if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED
                    && request.headers().contains_key(header::PROXY_AUTHORIZATION)
                {
                    self.auth_failed = true;
                    self.shutdown();
                }
            }
        }
    }
    fn admit<B>(&self, request: &Request<B>) -> Result<Option<AccessSession>, StatusCode> {
        if self.auth_failed {
            return Err(StatusCode::PROXY_AUTHENTICATION_REQUIRED);
        }
        authenticate(request, self.auth_token.as_ref())
    }

    fn spawn(
        &mut self,
        request: Request<h2::RecvStream>,
        mut respond: Responder,
        target: NetLocation,
        session: Option<AccessSession>,
    ) {
        let (Some(local), Some(global)) = (self.budget.acquire(1), self.resources.try_stream())
        else {
            respond.send_reset(h2::Reason::REFUSED_STREAM);
            return;
        };
        let service = self.service.clone();
        self.tasks.spawn(async move {
            let _permits = (local, global);
            let work = tunnel(request, respond, target, service);
            let result = match session {
                Some(session) => session.run(work).await,
                None => work.await,
            };
            if let Err(error) = result {
                log::debug!("HTTP/2 CONNECT stream ended: {error}");
            }
        });
    }
    async fn drain(&mut self) {
        // Clean H2 completion may precede consumption of the final buffered DATA.
        let deadline = tokio::time::Instant::now() + crate::util::SHUTDOWN_TIMEOUT;
        let _ = tokio::time::timeout_at(deadline, async {
            while self.tasks.join_next().await.is_some() {}
        })
        .await;
    }
}

fn validate<B>(request: &Request<B>) -> Result<NetLocation, StatusCode> {
    if request.method() != Method::CONNECT {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if request.extensions().get::<h2::ext::Protocol>().is_some()
        || request.uri().scheme().is_some()
        || request.uri().path_and_query().is_some()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    parse_authority(request.uri().authority().ok_or(StatusCode::BAD_REQUEST)?)
}
fn authenticate<B>(
    request: &Request<B>,
    auth: Option<&ProxyAuth>,
) -> Result<Option<AccessSession>, StatusCode> {
    let Some(auth) = auth else { return Ok(None) };
    let reject = StatusCode::PROXY_AUTHENTICATION_REQUIRED;
    let mut values = request
        .headers()
        .get_all(header::PROXY_AUTHORIZATION)
        .iter();
    let bytes = values.next().ok_or(reject)?.as_bytes();
    if values.next().is_some() || bytes.len() < 6 || !bytes[..6].eq_ignore_ascii_case(b"Basic ") {
        return Err(reject);
    }
    auth.basic(&bytes[6..]).map(Some).ok_or(reject)
}
fn parse_authority(authority: &http::uri::Authority) -> Result<NetLocation, StatusCode> {
    if authority.as_str().contains('@')
        || authority
            .port()
            .is_none_or(|port| !port.as_str().bytes().all(|byte| byte.is_ascii_digit()))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let target = NetLocation::from_authority(authority.as_str(), None)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if target.port() == 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(target)
}

fn reject(respond: &mut h2::server::SendResponse<Bytes>, status: StatusCode) -> io::Result<()> {
    let mut response = Response::builder().status(status);
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        response = response.header(header::PROXY_AUTHENTICATE, "Basic realm=\"proxy\"");
    } else if status == StatusCode::METHOD_NOT_ALLOWED {
        response = response.header(header::ALLOW, "CONNECT");
    }
    respond
        .send_response(response.body(()).unwrap(), true)
        .map_err(io::Error::other)?;
    Ok(())
}

async fn tunnel(
    request: Request<h2::RecvStream>,
    respond: h2::server::SendResponse<Bytes>,
    target: NetLocation,
    service: IngressService,
) -> io::Result<()> {
    let Some((stream, upstream)) = ingress::setup(request, respond, target, &service).await? else {
        return Ok(());
    };
    // The acquired stream retains the selected path, not the routing catalog.
    drop(service);
    relay(stream, upstream).await
}

async fn relay(
    mut stream: H2MultiStream,
    mut upstream: crate::tcp::tcp_handler::TcpClientSetupResult,
) -> io::Result<()> {
    let reset = stream.reset();
    tokio::select! {
        biased;
        _ = reset => Ok(()),
        _result = async {
            let _result = crate::copy_bidirectional::copy_bidirectional(
                &mut stream,
                &mut upstream.client_stream,
                false,
                false,
            ).await;
            if _result.is_ok() {
                crate::util::shutdown_stream_pair(&mut stream, &mut upstream.client_stream).await;
            }
            _result.map(|_| ())
        } => _result,
    }
}
