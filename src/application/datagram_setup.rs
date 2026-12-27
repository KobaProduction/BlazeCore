//! Fixed-destination and targeted datagram setup through protocol-neutral effects.
use core::future::Future;
use core::net::SocketAddr;

use blazecore_domain::datagram_setup::{
    DeadlineProfile, EarlyAction, FIRST_DATAGRAM_PEEK, PeekLimit, ReplyFormat, ReplyIdentity,
    SetupBudget,
};
use blazecore_domain::endpoint::{Endpoint, ResolvedEndpoint};
use blazecore_domain::ingress::ReplyCheckpoint;
use blazecore_domain::route_preparation::RouteEndpoint;

#[derive(Clone, Copy)]
pub enum FirstDatagram<'a> {
    Unavailable,
    /// The association driver already owns the packet and will forward it.
    Buffered(&'a [u8]),
    /// Read one framed datagram and retain it for relay.
    Peek,
}

pub struct Request<'a, L> {
    pub requested: L,
    pub first_datagram: FirstDatagram<'a>,
    pub reply_format: ReplyFormat,
    pub early_action: EarlyAction,
    pub deadlines: DeadlineProfile,
}

pub enum Prepared<L, D, F> {
    LocalDns { wire: L, service: D },
    Forward(F),
}

/// The prepared addressed input and its first-packet classification travel
/// together across the association admission boundary.
pub struct BufferedTarget<T, H> {
    prepared: T,
    hint: Option<H>,
}

impl<T, H> BufferedTarget<T, H> {
    pub fn new(prepared: T, hint: Option<H>) -> Self {
        Self { prepared, hint }
    }

    pub fn prepared(&self) -> &T {
        &self.prepared
    }

    pub fn hint_mut(&mut self) -> Option<&mut H> {
        self.hint.as_mut()
    }
}

pub enum PeekRead<P> {
    TimedOut,
    Read { bytes: P, empty_is_eof: bool },
}

pub struct Forward<L, R> {
    pub wire: L,
    pub target: ResolvedEndpoint<L>,
    pub route: R,
}

pub trait Deadlines<E>: Sync {
    fn run<T: Send>(
        &self,
        budget: SetupBudget,
        effect: impl Future<Output = T> + Send,
    ) -> impl Future<Output = Result<T, E>> + Send;
}

pub trait Context: Send + Sized {
    type Requested: Send;
    type Endpoint: RouteEndpoint + Send + Sync;
    type LocalDns: Send;
    type Prepared: Send;
    type Hint: Send;
    type Replay: AsRef<[u8]> + Send;
    type Route: Send;
    type Connected: Send;
    type Error: Send;

    fn prepare(&mut self, requested: Self::Requested) -> Result<Preparation<Self>, Self::Error>;
    fn has_protocol_rules(&self) -> bool;
    fn early_action(
        &mut self,
        action: EarlyAction,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
    fn ready_for_route(&mut self);
    fn peek_first(
        &mut self,
        limit: PeekLimit,
    ) -> impl Future<Output = Result<PeekRead<Self::Replay>, Self::Error>> + Send;
    fn classify(&self, datagram: &[u8]) -> Option<Self::Hint>;
    fn select(
        &mut self,
        prepared: Self::Prepared,
        hint: Option<Self::Hint>,
    ) -> impl Future<Output = SelectionResult<Self>> + Send;
    /// Return a silent destination for a buffered packet rejected by the selected route.
    fn reject_buffered(&mut self, _route: &Self::Route) -> Option<Self::Connected> {
        None
    }
    fn resolve_local_reply(
        &mut self,
        wire: &Self::Endpoint,
    ) -> impl Future<Output = Result<SocketAddr, Self::Error>> + Send;
    /// Some protocols require an IP in replies even when the outbound
    /// keeps the original hostname for remote resolution.
    fn pin_reply_address(&self, _route: &Self::Route) -> bool {
        true
    }
    fn resolve_forward_reply(
        &mut self,
        route: &mut Self::Route,
        target: &mut ResolvedEndpoint<Self::Endpoint>,
    ) -> impl Future<Output = Result<SocketAddr, Self::Error>> + Send;
    fn open_local_dns(&mut self, service: Self::LocalDns) -> Self::Connected;
    fn acquire(
        &mut self,
        route: Self::Route,
        target: ResolvedEndpoint<Self::Endpoint>,
    ) -> impl Future<Output = Result<Self::Connected, Self::Error>> + Send;
}

pub type Preparation<C> =
    Prepared<<C as Context>::Endpoint, <C as Context>::LocalDns, <C as Context>::Prepared>;

pub type Buffered<C> = BufferedTarget<Preparation<C>, <C as Context>::Hint>;

pub type SelectionResult<C> =
    Result<Option<Forward<<C as Context>::Endpoint, <C as Context>::Route>>, <C as Context>::Error>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    Prepare,
    EarlyAction,
    Inspect,
    Select,
    ReplyIdentity,
    Acquire,
    Budget(SetupBudget),
}

#[derive(Debug, Eq, PartialEq)]
pub enum Cause<E> {
    Effect(E),
    Blocked,
    EndOfStream,
}

#[derive(Debug)]
pub struct SetupError<E> {
    pub stage: Stage,
    pub cause: Cause<E>,
    pub reply: ReplyCheckpoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    Forwarding,
    Rejected,
}

pub struct Completed<C: Context> {
    pub outbound: C::Connected,
    pub reply_identity: C::Endpoint,
    pub disposition: Disposition,
    pub replay: Option<C::Replay>,
    pub reply: ReplyCheckpoint,
    pub initial_flush_done: bool,
}

#[derive(Default)]
struct Progress {
    reply: ReplyCheckpoint,
    initial_flush_done: bool,
}

impl Progress {
    fn failure<E>(&self, stage: Stage, cause: Cause<E>) -> SetupError<E> {
        SetupError {
            stage,
            cause,
            reply: self.reply,
        }
    }
}

/// Prepare and classify before the driver looks up a block, reserves capacity,
/// or copies the first datagram into the startup queue.
pub fn prepare_buffered<C: Context>(
    context: &mut C,
    requested: C::Requested,
    packet: &[u8],
) -> Result<Buffered<C>, C::Error> {
    let prepared = context.prepare(requested)?;
    let hint = if context.has_protocol_rules() && matches!(prepared, Prepared::Forward(_)) {
        context.classify(packet)
    } else {
        None
    };
    Ok(BufferedTarget::new(prepared, hint))
}

/// Route already-classified input without consuming the caller's transport
/// operation. The addressed caller owns the setup timeout.
pub async fn route_buffered<C: Context>(
    context: &mut C,
    target: Buffered<C>,
    format: ReplyFormat,
) -> Result<Routed<C>, SetupError<C::Error>> {
    let (routed, _) = select_route(
        context,
        target.prepared,
        Inspection::Classified(target.hint),
        format,
        &Progress::default(),
    )
    .await?;
    Ok(routed)
}

pub async fn setup_buffered<C: Context>(
    context: &mut C,
    target: Buffered<C>,
    format: ReplyFormat,
) -> Result<Completed<C>, SetupError<C::Error>> {
    let routed = route_buffered(context, target, format).await?;
    acquire_route(context, routed, None, &Progress::default()).await
}

pub async fn setup<C: Context, D: Deadlines<C::Error>>(
    context: &mut C,
    deadlines: &D,
    request: Request<'_, C::Requested>,
) -> Result<Completed<C>, SetupError<C::Error>> {
    let mut progress = Progress::default();
    if request.deadlines == DeadlineProfile::WholeSetup {
        let result = deadlines
            .run(
                SetupBudget::Whole,
                setup_inner(context, deadlines, request, &mut progress),
            )
            .await;
        return result.map_err(|error| {
            progress.failure(Stage::Budget(SetupBudget::Whole), Cause::Effect(error))
        })?;
    }
    setup_inner(context, deadlines, request, &mut progress).await
}

async fn setup_inner<C: Context, D: Deadlines<C::Error>>(
    context: &mut C,
    deadlines: &D,
    request: Request<'_, C::Requested>,
    progress: &mut Progress,
) -> Result<Completed<C>, SetupError<C::Error>> {
    let split = request.deadlines == DeadlineProfile::RouteAndAcquire;
    let format = request.reply_format;
    let (prepared, input) = prepare_input(context, request, progress).await?;
    context.ready_for_route();
    let route = select_route(context, prepared, input, format, progress);
    let (routed, replay) = run_phase(deadlines, split, SetupBudget::Route, route, progress).await?;
    let acquire = acquire_route(context, routed, replay, progress);
    run_phase(deadlines, split, SetupBudget::Acquire, acquire, progress).await
}

async fn run_phase<E: Send, T: Send>(
    deadlines: &impl Deadlines<E>,
    split: bool,
    budget: SetupBudget,
    effect: impl Future<Output = Result<T, SetupError<E>>> + Send,
    progress: &Progress,
) -> Result<T, SetupError<E>> {
    if !split {
        return effect.await;
    }
    deadlines
        .run(budget, effect)
        .await
        .map_err(|error| progress.failure(Stage::Budget(budget), Cause::Effect(error)))?
}

async fn prepare_input<'a, C: Context>(
    context: &mut C,
    request: Request<'a, C::Requested>,
    progress: &mut Progress,
) -> Result<(Preparation<C>, Inspection<'a, C::Hint>), SetupError<C::Error>> {
    let prepared = context
        .prepare(request.requested)
        .map_err(|error| progress.failure(Stage::Prepare, Cause::Effect(error)))?;
    let first_datagram = if matches!(prepared, Prepared::Forward(_)) && context.has_protocol_rules()
    {
        request.first_datagram
    } else {
        FirstDatagram::Unavailable
    };
    if matches!(first_datagram, FirstDatagram::Peek) {
        optimistic(context, progress, request.early_action).await?;
    }

    Ok((prepared, Inspection::Raw(first_datagram)))
}

async fn optimistic<C: Context>(
    context: &mut C,
    progress: &mut Progress,
    action: EarlyAction,
) -> Result<(), SetupError<C::Error>> {
    match action {
        EarlyAction::None => return Ok(()),
        EarlyAction::Flush => {}
        EarlyAction::Acknowledge => progress.reply.commit(),
    }
    context
        .early_action(action)
        .await
        .map_err(|error| progress.failure(Stage::EarlyAction, Cause::Effect(error)))?;
    progress.initial_flush_done = true;
    Ok(())
}

mod routing;
pub use routing::Routed;
use routing::{Inspection, acquire_route, select_route};

#[cfg(test)]
mod tests;
