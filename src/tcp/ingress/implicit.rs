//! Shared TCP setup for protocols that do not write a success frame during setup.

use std::io;

use blazecore_application::ingress::{self, Context, Failure, PhaseBoundary, Responses};
use blazecore_domain::ingress::{Disposition, RouteBudgetStart, SetupPhase};
use tokio::{
    io::AsyncWriteExt,
    time::{Instant, timeout_at},
};

use super::{IngressService, InspectedTcp, PreparedTcp, RoutedTcp, TcpRoute};
use crate::{
    address::NetLocation,
    async_stream::AsyncStream,
    control::tracked_stream::during_flow,
    util::{STREAM_SETUP_TIMEOUT, timeout_stream_setup},
};

pub(crate) async fn setup<S: AsyncStream>(
    stream: &mut S,
    service: IngressService,
    prepare: impl FnOnce(&IngressService) -> io::Result<PreparedTcp> + Send,
    on_connected: impl FnOnce(&NetLocation) + Send,
) -> io::Result<Option<RoutedTcp>> {
    let mut attempt = super::Attempt::default();
    let acquired = ingress::acquire_route(&mut Routing {
        attempt: &mut attempt,
        stream: &mut *stream,
        service: &service,
        prepare: Some(prepare),
        route_deadline: None,
    })
    .await;
    drop(service);

    let mut wire = Wire {
        stream,
        on_connected: Some(on_connected),
        attempt,
    };
    ingress::finish(&mut wire, acquired)
        .await
        .map_err(|failure| failure.error)
}

struct Routing<'a, 's, S, P> {
    stream: &'s mut S,
    service: &'a IngressService,
    attempt: &'s mut super::Attempt,
    prepare: Option<P>,
    route_deadline: Option<Instant>,
}

impl<S, P> PhaseBoundary for Routing<'_, '_, S, P> {
    fn begin_phase(&mut self, phase: SetupPhase) {
        if phase == SetupPhase::Route {
            self.route_deadline = Some(Instant::now() + STREAM_SETUP_TIMEOUT);
        }
    }
}

impl<'a, S: AsyncStream, P> Context for Routing<'a, '_, S, P>
where
    P: FnOnce(&IngressService) -> io::Result<PreparedTcp> + Send,
{
    type Prepared = PreparedTcp;
    type Inspected = InspectedTcp;
    type Route = TcpRoute<'a>;
    type Connected = RoutedTcp;
    type Error = io::Error;

    fn route_budget_start(&self) -> RouteBudgetStart {
        RouteBudgetStart::AfterEarlyAck
    }

    fn prepare(&mut self) -> io::Result<PreparedTcp> {
        self.prepare.take().expect("prepare called once")(self.service)
    }

    fn needs_early_ack(&self, _: &PreparedTcp) -> bool {
        false
    }

    async fn early_ack(&mut self) -> io::Result<()> {
        Ok(())
    }

    async fn inspect(&mut self, prepared: PreparedTcp) -> io::Result<InspectedTcp> {
        let attempt = prepared.attempt.clone();
        before(self.route_deadline.unwrap(), prepared.inspect(self.stream))
            .await
            .inspect_err(|e| attempt.fail(e.kind()))
    }

    async fn evaluate_route(&mut self, inspected: InspectedTcp) -> io::Result<TcpRoute<'a>> {
        let attempt = inspected.attempt.clone();
        before(
            self.route_deadline.unwrap(),
            self.service.evaluate(inspected),
        )
        .await
        .inspect_err(|e| attempt.fail(e.kind()))
    }

    fn disposition(&self, route: &TcpRoute<'a>) -> Disposition {
        route.disposition()
    }

    async fn acquire(&mut self, route: TcpRoute<'a>) -> io::Result<RoutedTcp> {
        *self.attempt = route.info.attempt.clone();
        timeout_stream_setup(route.connect(self.service.resolver()))
            .await
            .inspect_err(|e| self.attempt.fail(e.kind()))
    }

    async fn final_ack(&mut self, _: &mut RoutedTcp) -> io::Result<()> {
        Ok(())
    }

    async fn initial_data(&mut self, _: &mut RoutedTcp) -> io::Result<()> {
        Ok(())
    }

    async fn failure_reply(&mut self, _: Failure<'_, io::Error>) -> io::Result<()> {
        Ok(())
    }

    async fn cleanup(&mut self) {}
}

async fn before<T>(
    deadline: Instant,
    operation: impl std::future::Future<Output = io::Result<T>>,
) -> io::Result<T> {
    timeout_at(deadline, operation)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "stream setup timed out"))?
}

struct Wire<'a, S, C> {
    stream: &'a mut S,
    on_connected: Option<C>,
    attempt: super::Attempt,
}

impl<S: AsyncStream, C> Wire<'_, S, C> {
    async fn send_early_data(
        &mut self,
        setup: &mut crate::tcp::tcp_handler::TcpClientSetupResult,
    ) -> io::Result<()> {
        if let Some(data) = setup.early_data.take() {
            let flow = setup.client_stream.flow().cloned();
            during_flow(
                flow.as_deref(),
                timeout_stream_setup(async {
                    self.stream.write_all(&data).await?;
                    self.stream.flush().await
                }),
            )
            .await?;
        }
        Ok(())
    }
}
impl<S: AsyncStream, C> Responses for Wire<'_, S, C>
where
    C: FnOnce(&NetLocation) + Send,
{
    type Connected = RoutedTcp;
    type Error = io::Error;

    async fn final_ack(&mut self, routed: &mut RoutedTcp) -> io::Result<()> {
        self.on_connected.take().expect("final ack called once")(&routed.wire_destination);
        Ok(())
    }

    async fn initial_data(&mut self, routed: &mut RoutedTcp) -> io::Result<()> {
        let setup = routed
            .setup
            .as_mut()
            .expect("acquired routes have a stream");
        if let Err(error) = self.send_early_data(setup).await {
            routed.setup_failed(&self.attempt, "initial_data", &error);
            return Err(error);
        }
        if !routed.prefix.is_empty() {
            timeout_stream_setup(async {
                setup.client_stream.write_all(&routed.prefix).await?;
                setup.client_stream.flush().await
            })
            .await
            .inspect_err(|error| routed.setup_failed(&self.attempt, "initial_data", error))?;
        }
        drop(std::mem::take(&mut routed.prefix));
        Ok(())
    }

    async fn failure_reply(&mut self, _: Failure<'_, io::Error>) -> io::Result<()> {
        Ok(())
    }

    async fn cleanup(&mut self) {}
}
