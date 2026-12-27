use super::*;

pub(super) enum Inspection<'a, H> {
    Raw(FirstDatagram<'a>),
    Classified(Option<H>),
}

pub enum Routed<C: Context> {
    Local(C::Connected, C::Endpoint),
    Rejected(C::Connected, C::Endpoint),
    Forward {
        route: C::Route,
        target: ResolvedEndpoint<C::Endpoint>,
        reply_identity: C::Endpoint,
    },
}

pub(super) async fn select_route<C: Context>(
    context: &mut C,
    prepared: Preparation<C>,
    input: Inspection<'_, C::Hint>,
    format: ReplyFormat,
    progress: &Progress,
) -> Result<(Routed<C>, Option<C::Replay>), SetupError<C::Error>> {
    match prepared {
        Prepared::LocalDns { wire, service } => {
            let identity = match format.identity(wire) {
                ReplyIdentity::Ready(wire) => wire,
                ReplyIdentity::NeedsAddress(wire) => {
                    to_identity(context.resolve_local_reply(&wire).await.map_err(|error| {
                        progress.failure(Stage::ReplyIdentity, Cause::Effect(error))
                    })?)
                }
            };
            // Local DNS stream creation belongs to the route phase.
            let connection = context.open_local_dns(service);
            Ok((Routed::Local(connection, identity), None))
        }
        Prepared::Forward(prepared) => {
            select_forward(context, prepared, input, format, progress).await
        }
    }
}

async fn select_forward<C: Context>(
    context: &mut C,
    prepared: C::Prepared,
    input: Inspection<'_, C::Hint>,
    format: ReplyFormat,
    progress: &Progress,
) -> Result<(Routed<C>, Option<C::Replay>), SetupError<C::Error>> {
    let buffered = matches!(&input, Inspection::Classified(_));
    let (hint, replay) = match input {
        Inspection::Raw(raw) => inspect(context, raw, progress).await?,
        Inspection::Classified(hint) => (hint, None),
    };
    let selected = context
        .select(prepared, hint)
        .await
        .map_err(|error| progress.failure(Stage::Select, Cause::Effect(error)))?
        .ok_or_else(|| progress.failure(Stage::Select, Cause::Blocked))?;
    if buffered && let Some(sink) = context.reject_buffered(&selected.route) {
        return Ok((Routed::Rejected(sink, selected.wire), replay));
    }
    let route = forward_identity(context, selected, format)
        .await
        .map_err(|error| progress.failure(Stage::ReplyIdentity, Cause::Effect(error)))?;
    Ok((route, replay))
}

async fn inspect<C: Context>(
    context: &mut C,
    input: FirstDatagram<'_>,
    progress: &Progress,
) -> Result<(Option<C::Hint>, Option<C::Replay>), SetupError<C::Error>> {
    match input {
        FirstDatagram::Unavailable => Ok((None, None)),
        FirstDatagram::Buffered(bytes) => Ok((context.classify(bytes), None)),
        FirstDatagram::Peek => peek(context, progress).await,
    }
}

async fn peek<C: Context>(
    context: &mut C,
    progress: &Progress,
) -> Result<(Option<C::Hint>, Option<C::Replay>), SetupError<C::Error>> {
    match context
        .peek_first(FIRST_DATAGRAM_PEEK)
        .await
        .map_err(|error| progress.failure(Stage::Inspect, Cause::Effect(error)))?
    {
        PeekRead::TimedOut => Ok((None, None)),
        PeekRead::Read {
            bytes,
            empty_is_eof,
        } => {
            if bytes.as_ref().is_empty() && empty_is_eof {
                return Err(progress.failure(Stage::Inspect, Cause::EndOfStream));
            }
            Ok((context.classify(bytes.as_ref()), Some(bytes)))
        }
    }
}

async fn forward_identity<C: Context>(
    context: &mut C,
    selected: Forward<C::Endpoint, C::Route>,
    format: ReplyFormat,
) -> Result<Routed<C>, C::Error> {
    let Forward {
        wire,
        mut route,
        mut target,
    } = selected;
    let format = format.for_route(context.pin_reply_address(&route));
    let reply_identity = match format.identity(wire) {
        ReplyIdentity::Ready(wire) => wire,
        ReplyIdentity::NeedsAddress(_) => {
            let address = reply_address(context, &mut route, &mut target).await?;
            to_identity(address)
        }
    };
    Ok(Routed::Forward {
        route,
        target,
        reply_identity,
    })
}

async fn reply_address<C: Context>(
    context: &mut C,
    route: &mut C::Route,
    target: &mut ResolvedEndpoint<C::Endpoint>,
) -> Result<SocketAddr, C::Error> {
    if let Some(address) = target.resolved_addr() {
        return Ok(address);
    }
    let address = context.resolve_forward_reply(route, target).await?;
    if context.pin_reply_address(route) {
        target.set_resolved(address);
    }
    Ok(address)
}

fn to_identity<L: RouteEndpoint>(address: SocketAddr) -> L {
    Endpoint::from_ip_addr(address.ip(), address.port()).into()
}

pub(super) async fn acquire_route<C: Context>(
    context: &mut C,
    routed: Routed<C>,
    replay: Option<C::Replay>,
    progress: &Progress,
) -> Result<Completed<C>, SetupError<C::Error>> {
    let (outbound, reply_identity, disposition) = open_route(context, routed, progress).await?;
    Ok(Completed {
        outbound,
        reply_identity,
        disposition,
        replay,
        reply: progress.reply,
        initial_flush_done: progress.initial_flush_done,
    })
}

async fn open_route<C: Context>(
    context: &mut C,
    routed: Routed<C>,
    progress: &Progress,
) -> Result<(C::Connected, C::Endpoint, Disposition), SetupError<C::Error>> {
    Ok(match routed {
        Routed::Local(outbound, identity) => (outbound, identity, Disposition::Forwarding),
        Routed::Rejected(outbound, identity) => (outbound, identity, Disposition::Rejected),
        Routed::Forward {
            route,
            target,
            reply_identity,
        } => (
            context
                .acquire(route, target)
                .await
                .map_err(|error| progress.failure(Stage::Acquire, Cause::Effect(error)))?,
            reply_identity,
            Disposition::Forwarding,
        ),
    })
}
