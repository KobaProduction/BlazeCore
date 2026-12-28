use std::{collections::HashMap, future::poll_fn, io, sync::Arc};

use bytes::Bytes;
use h2::{
    Reason, RecvStream, SendStream,
    server::{Builder, Connection, SendResponse},
};
use http::{Request, Response};
use http_body_util::BodyExt;
use hyper::body::Body as _;
use tokio::{
    task::JoinSet,
    time::{Instant, timeout_at},
};

use super::{
    Action, Body, HEADER_LIMIT, HEADER_TIMEOUT, HttpRouter, Input, Session, Target, local_response,
};
use crate::{
    async_stream::AsyncStream,
    resources::{Budget, BudgetPermit},
    xhttp::XhttpServer,
};

type Carrier = Connection<Box<dyn AsyncStream>, Bytes>;
type RequestStream = Request<RecvStream>;
type Responder = SendResponse<Bytes>;

#[derive(Default)]
struct Requests {
    tasks: JoinSet<()>,
    // Routes to the same inbound share its per-connection cap.
    budgets: HashMap<String, Arc<Budget>>,
}

impl HttpRouter {
    fn h2_limit(&self) -> usize {
        self.resources
            .limits()
            .max_streams_per_connection
            .unwrap_or(64)
            .min(64)
    }

    fn h2_builder(&self, limit: usize) -> Builder {
        let mut builder = Builder::new();
        builder
            .max_concurrent_streams(limit as u32)
            .max_header_list_size(HEADER_LIMIT as u32)
            .max_send_buffer_size(HEADER_LIMIT)
            .max_encoder_header_table_size(4096);
        if let Some((stream, connection)) = self.h2_windows {
            builder
                .initial_window_size(stream)
                .initial_connection_window_size(connection);
        }
        builder
    }
}

impl Session {
    pub(super) async fn serve_h2(self, stream: Box<dyn AsyncStream>) -> io::Result<()> {
        let limit = self.router.h2_limit();
        let prohibited = stream
            .tls_cipher_suite()
            .is_some_and(|s| !XhttpServer::permits_h2_cipher(s));
        let deadline = Instant::now() + HEADER_TIMEOUT;
        let handshake = self.router.h2_builder(limit).handshake(stream);
        let mut conn: Carrier = timeout_at(deadline, handshake)
            .await?
            .map_err(io::Error::other)?;
        if prohibited {
            conn.abrupt_shutdown(Reason::INADEQUATE_SECURITY);
            let _ = timeout_at(deadline, poll_fn(|cx| conn.poll_closed(cx))).await;
            return Err(io::Error::other("HTTP/2 prohibited TLS cipher suite"));
        }
        self.accept_h2(conn, deadline, limit).await
    }

    async fn accept_h2(
        &self,
        mut conn: Carrier,
        deadline: Instant,
        limit: usize,
    ) -> io::Result<()> {
        let mut requests = Requests::default();
        let mut next = timeout_at(deadline, conn.accept()).await?;
        while let Some(stream) = next {
            let (request, mut respond) = stream.map_err(io::Error::other)?;
            while requests.tasks.try_join_next().is_some() {}
            if requests.tasks.len() >= limit {
                respond.send_reset(Reason::REFUSED_STREAM);
            } else {
                self.dispatch(&mut requests, request, respond);
            }
            next = conn.accept().await;
        }
        Ok(())
    }

    fn dispatch(
        &self,
        requests: &mut Requests,
        mut request: RequestStream,
        mut respond: Responder,
    ) {
        let action = self.select(&mut request);
        let Some(Action::Forward(target)) = action else {
            if let Ok(response) = local_response(action) {
                let _ = respond.send_response(response.map(|_| ()), true);
            }
            return;
        };
        if let Some(server) = target.direct_http() {
            requests.direct(&target.inbound, server, request, respond, self.endpoints);
        } else {
            requests
                .tasks
                .spawn(self.clone().network(target.clone(), request, respond));
        }
    }

    async fn network(self, target: Target, request: RequestStream, mut respond: Responder) {
        let response = tokio::select! {
            _ = poll_fn(|cx| respond.poll_reset(cx)) => return,
            _response = self.forward(&target, request.map(Input::H2)) => _response,
        };
        let _ = relay(response, respond).await;
    }
}

impl Requests {
    fn permit(&mut self, name: &str, server: &XhttpServer) -> Option<BudgetPermit> {
        if let Some(budget) = self.budgets.get(name) {
            return budget.acquire(1);
        }
        let budget = Arc::new(Budget::new(Some(server.h2_request_limit())));
        self.budgets.insert(name.to_owned(), budget.clone());
        budget.acquire(1)
    }

    fn direct(
        &mut self,
        name: &str,
        server: &XhttpServer,
        request: RequestStream,
        mut respond: Responder,
        endpoints: crate::xhttp::Endpoints,
    ) {
        let Some(permit) = self.permit(name, server) else {
            respond.send_reset(Reason::REFUSED_STREAM);
            return;
        };
        let server = server.clone();
        self.tasks.spawn(async move {
            let _permit = permit;
            server.handle_h2(request, respond, endpoints).await;
        });
    }
}

async fn relay(response: Response<Body>, mut respond: Responder) -> io::Result<()> {
    let (parts, mut body) = response.into_parts();
    let empty = body.is_end_stream();
    let mut send = respond
        .send_response(Response::from_parts(parts, ()), empty)
        .map_err(io::Error::other)?;
    if empty {
        return Ok(());
    }
    write_body(&mut body, &mut send).await
}

async fn write_body(body: &mut Body, send: &mut SendStream<Bytes>) -> io::Result<()> {
    loop {
        let frame = tokio::select! {
            _ = poll_fn(|cx| send.poll_reset(cx)) => return Ok(()),
            _frame = body.frame() => _frame.transpose()?,
        };
        let Some(data) = frame.and_then(|frame| frame.into_data().ok()) else {
            return send.send_data(Bytes::new(), true).map_err(io::Error::other);
        };
        write_data(send, data).await?;
    }
}

async fn write_data(send: &mut SendStream<Bytes>, mut data: Bytes) -> io::Result<()> {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let capacity = poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or(io::ErrorKind::BrokenPipe)?
            .map_err(io::Error::other)?;
        let size = capacity.min(data.len());
        if size > 0 {
            send.send_data(data.split_to(size), false)
                .map_err(io::Error::other)?;
        }
    }
    Ok(())
}
