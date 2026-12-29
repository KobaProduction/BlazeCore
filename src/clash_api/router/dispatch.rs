use super::super::management::Endpoint;
use super::*;
use tokio::sync::{OwnedSemaphorePermit, SemaphorePermit};
type Permit = Arc<OwnedSemaphorePermit>;
struct Parsed<'a> {
    parts: Vec<String>,
    query: HashMap<String, String>,
    body: bytes::Bytes,
    management: Option<Endpoint>,
    transport: Transport,
    _admission: Option<SemaphorePermit<'a>>,
}
pub(super) async fn dispatch(
    request: &mut Request<Incoming>,
    config: &ClashApiConfig,
    state: &Arc<ApiState>,
    connection: CancellationToken,
    connection_permit: Arc<tokio::sync::OwnedSemaphorePermit>,
) -> Response<Body> {
    let parsed = match Parsed::read(request, config, state).await {
        Ok(parsed) => parsed,
        Err(Rejection::Unauthorized) => return unauthorized(),
        Err(Rejection::Invalid(status, message)) => return error(status, message),
    };
    let channel = Connection {
        connection,
        connection_permit,
    };
    parsed.respond(request, config, state, channel).await
}
enum Rejection {
    Unauthorized,
    Invalid(StatusCode, &'static str),
}
fn unauthorized() -> Response<Body> {
    let mut response = error(StatusCode::UNAUTHORIZED, "Unauthorized");
    response
        .headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}
impl<'a> Parsed<'a> {
    async fn respond(
        self,
        request: &mut Request<Incoming>,
        config: &ClashApiConfig,
        state: &Arc<ApiState>,
        channel: Connection,
    ) -> Response<Body> {
        if let Some(endpoint) = self.management {
            let has_origin = request.headers().contains_key(hyper::header::ORIGIN);
            return endpoint
                .handle(request.method(), has_origin, config, state, &self.body)
                .await;
        }
        if matches!(self.transport, Transport::Single) {
            return route(
                request.method(),
                &self.parts,
                &self.query,
                &self.body,
                state,
            )
            .await;
        }
        self.subscribe(request, state, channel)
    }

    fn subscribe(
        &self,
        request: &mut Request<Incoming>,
        state: &Arc<ApiState>,
        channel: Connection,
    ) -> Response<Body> {
        let sub = match streams::Subscription::parse(&self.parts[0], &self.query) {
            Ok(sub) => sub,
            Err(err) => return error(StatusCode::BAD_REQUEST, &err.to_string()),
        };
        subscribe(
            request,
            state,
            sub,
            &self.query,
            matches!(self.transport, Transport::Socket),
            channel,
        )
    }
    async fn read(
        request: &mut Request<Incoming>,
        config: &ClashApiConfig,
        state: &'a ApiState,
    ) -> Result<Self, Rejection> {
        let segments = segments(request.uri().path());
        let transport = Transport::authorize(request, config, segments.as_deref().ok())?;
        let management = segments.as_deref().ok().and_then(Endpoint::from_path);
        let (body, permit) = read_admitted(request, config, state, &management).await?;
        let parts = segments
            .map_err(|()| Rejection::Invalid(StatusCode::BAD_REQUEST, "invalid path encoding"))?;

        Ok(Self {
            parts,
            query: query(request),
            body,
            management,
            transport,
            _admission: permit,
        })
    }
}
enum Transport {
    Single,
    Http,
    Socket,
}
impl Transport {
    fn authorize(
        request: &Request<Incoming>,
        config: &ClashApiConfig,
        segments: Option<&[String]>,
    ) -> Result<Self, Rejection> {
        let path = match segments {
            Some([part]) if request.method() == Method::GET => part.as_str(),
            _ => "",
        };
        let supported = matches!(path, "connections" | "traffic" | "memory" | "logs");
        let websocket = supported && hyper_tungstenite::is_upgrade_request(request);
        let diagnostics = path == "logs" && query(request).contains_key("channel");
        if diagnostics {
            authorize_logs(request, config)?;
        }
        if !auth::authenticated(request, config, websocket && !diagnostics) {
            return Err(Rejection::Unauthorized);
        }
        Ok(Self::choose(websocket, path))
    }

    fn choose(websocket: bool, path: &str) -> Self {
        if websocket {
            Self::Socket
        } else if matches!(path, "traffic" | "memory" | "logs") {
            Self::Http
        } else {
            Self::Single
        }
    }
}
fn authorize_logs(request: &Request<Incoming>, config: &ClashApiConfig) -> Result<(), Rejection> {
    if !config.management_api || !matches!(config.bind, crate::config::BindLocation::Path(_)) {
        return Err(Rejection::Invalid(StatusCode::NOT_FOUND, "Not Found"));
    }
    if request.headers().contains_key(hyper::header::ORIGIN) || query(request).contains_key("token")
    {
        return Err(Rejection::Invalid(StatusCode::FORBIDDEN, "Forbidden"));
    }
    Ok(())
}
fn query(request: &Request<Incoming>) -> HashMap<String, String> {
    url::form_urlencoded::parse(request.uri().query().unwrap_or("").as_bytes())
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect::<HashMap<_, _>>()
}
type Admitted<'a> = (bytes::Bytes, Option<SemaphorePermit<'a>>);
async fn read_admitted<'a>(
    request: &mut Request<Incoming>,
    config: &ClashApiConfig,
    state: &'a ApiState,
    management: &Option<Endpoint>,
) -> Result<Admitted<'a>, Rejection> {
    let inbound_write = management
        .as_ref()
        .is_some_and(|route| route.inbound_write(request.method(), config));
    let permit = management_write_slot(state, inbound_write).map_err(|_| {
        Rejection::Invalid(
            StatusCode::SERVICE_UNAVAILABLE,
            "inbound access write capacity reached",
        )
    })?;
    let large_body =
        inbound_write || matches!(management, Some(Endpoint::Probe)) && config.management_api;
    let body = read_body(request.body_mut(), large_body)
        .await
        .map_err(|(status, message)| Rejection::Invalid(status, message))?;
    Ok((body, permit))
}
struct Connection {
    connection: CancellationToken,
    connection_permit: Permit,
}
fn subscribe(
    request: &mut Request<Incoming>,
    state: &Arc<ApiState>,
    subscription: streams::Subscription,
    query: &HashMap<String, String>,
    websocket: bool,
    channel: Connection,
) -> Response<Body> {
    let Ok(permit) = state.runtime.subscribers.clone().try_acquire_owned() else {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "subscription limit reached",
        );
    };
    let subscription = match subscription.attach(state, query) {
        Ok(sub) => sub,
        Err(err) => return error(StatusCode::BAD_REQUEST, &err.to_string()),
    };
    if websocket {
        let connection = channel.connection_permit;
        upgrade(request, state, subscription, permit, connection)
    } else {
        http(state, subscription, permit, channel.connection)
    }
}
fn upgrade(
    request: &mut Request<Incoming>,
    state: &Arc<ApiState>,
    subscription: streams::Subscription,
    permit: OwnedSemaphorePermit,
    connection_permit: Permit,
) -> Response<Body> {
    let mut websocket_config = hyper_tungstenite::tungstenite::protocol::WebSocketConfig::default();
    websocket_config.max_message_size = Some(64 * 1024);
    websocket_config.max_frame_size = Some(64 * 1024);
    match hyper_tungstenite::upgrade(request, Some(websocket_config)) {
        Ok((response, websocket)) => {
            state.tasks.spawn(streams::websocket(
                state.clone(),
                websocket,
                subscription,
                permit,
                connection_permit,
            ));
            response.map(|body| body.map_err(|never| match never {}).boxed_unsync())
        }
        Err(_) => error(StatusCode::BAD_REQUEST, "invalid WebSocket upgrade"),
    }
}
fn http(
    state: &Arc<ApiState>,
    subscription: streams::Subscription,
    permit: OwnedSemaphorePermit,
    connection: CancellationToken,
) -> Response<Body> {
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    state.tasks.spawn(streams::http(
        state.clone(),
        sender,
        subscription,
        connection,
        permit,
    ));
    let stream = futures::stream::unfold(receiver, |mut receiver| async {
        receiver.recv().await.map(|frame| (frame, receiver))
    });
    Response::builder()
        .header("content-type", "application/json")
        .header("cache-control", "no-cache")
        .body(http_body_util::StreamBody::new(stream).boxed_unsync())
        .unwrap()
}
