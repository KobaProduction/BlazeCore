//! Relays traffic from the TUN stack and owns its async forwarding tasks.

use std::{io, sync::Arc};

use log::{debug, info};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
};
use tokio_util::task::TaskTracker;

use crate::{
    address::NetLocation,
    client_proxy_selector::ClientProxySelector,
    resolver::Resolver,
    resources::PacketResourceLimits,
    routing::PacketRoute,
    routing::{
        packet_tcp::handle_tcp_connection,
        packet_udp::{PacketUdpManager, UdpHandler},
    },
};

use super::tcp_stack_direct::{
    NewTcpConnection, PACKET_QUEUE_CAPACITY, StackConfig, TcpStackDirect,
};
#[derive(Clone)]
pub(super) struct RelayClients {
    route: PacketRoute,
    resources: Arc<crate::resources::ResourceScope>,
}
impl RelayClients {
    pub(super) fn new(
        selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> Self {
        Self {
            route: PacketRoute::new(selector, resolver),
            resources: resources.clone(),
        }
    }
}
pub(super) async fn relay_tun(
    mut tcp_stack: TcpStackDirect,
    config: StackConfig,
    clients: RelayClients,
    shutdown_rx: oneshot::Receiver<()>,
    ready: &mut Option<oneshot::Sender<std::io::Result<()>>>,
) -> std::io::Result<()> {
    let (tcp, udp) = open_handlers(&mut tcp_stack);
    tcp_stack.ready().await?;
    let mut tasks = JoinSet::new();
    let flow_tasks = TaskTracker::new();
    if config.tcp_enabled {
        tasks.spawn(handle_tcp_packets(tcp, clients.clone(), flow_tasks.clone()));
    }
    if config.udp_enabled {
        let route = clients.route.clone();
        let limits = config.resource_limits;
        tasks.spawn(handle_udp_packets(udp, route, limits, flow_tasks.clone()));
    }
    signal_readiness(ready);

    let result = supervise_relay(shutdown_rx, tcp_stack.finished(), tasks, flow_tasks).await;

    // tcp_stack is dropped here, which stops the stack thread

    info!("TUN server stopped");
    result
}

fn signal_readiness(ready: &mut Option<oneshot::Sender<io::Result<()>>>) {
    info!("TUN server started successfully");
    if let Some(ready) = ready.take() {
        let _ = ready.send(Ok(()));
    }
}

fn open_handlers(
    stack: &mut TcpStackDirect,
) -> (mpsc::UnboundedReceiver<NewTcpConnection>, UdpHandler) {
    let udp = stack.take_udp_rx().expect("udp_rx already taken");
    let (responses, receiver) = mpsc::channel(PACKET_QUEUE_CAPACITY);
    stack.set_udp_response_tx(receiver);
    let tcp = stack.take_tcp_rx().expect("tcp_rx already taken");
    (tcp, UdpHandler::new(udp, responses, stack.wake_handle()))
}

async fn handle_tcp_packets(
    mut tcp_conn_rx: mpsc::UnboundedReceiver<NewTcpConnection>,
    clients: RelayClients,
    flow_tasks: TaskTracker,
) -> io::Result<()> {
    info!("Starting TCP connection handler");
    let mut connections = JoinSet::new();
    loop {
        let new_conn = tokio::select! {
            _conn = tcp_conn_rx.recv() => match _conn {
                Some(_conn) => _conn,
                None => break,
            },
            _ = connections.join_next(), if !connections.is_empty() => continue,
        };
        connections.spawn(flow_tasks.track_future(forward_tcp(new_conn, clients.clone())));
    }

    debug!("TCP connection handler ended");
    Ok(())
}

async fn forward_tcp(new_conn: NewTcpConnection, clients: RelayClients) {
    let remote_addr = new_conn.remote_addr;
    let target = NetLocation::from_ip_addr(remote_addr.ip(), remote_addr.port());

    debug!("Handling TCP connection to {:?}", target);

    if let Err(e) = handle_tcp_connection(
        new_conn.connection,
        target,
        clients.route,
        Some(new_conn.source_addr),
        &clients.resources,
    )
    .await
    {
        debug!("TCP connection to {} failed: {}", remote_addr, e);
    }
}

async fn supervise_relay(
    shutdown_rx: oneshot::Receiver<()>,
    stack_finished: impl Future<Output = io::Result<()>>,
    mut tasks: JoinSet<io::Result<()>>,
    flow_tasks: TaskTracker,
) -> io::Result<()> {
    let result = wait_for_exit(shutdown_rx, stack_finished, &mut tasks).await;
    tasks.shutdown().await;
    flow_tasks.close();
    flow_tasks.wait().await;
    result
}

async fn wait_for_exit(
    mut shutdown_rx: oneshot::Receiver<()>,
    stack_finished: impl Future<Output = io::Result<()>>,
    tasks: &mut JoinSet<io::Result<()>>,
) -> io::Result<()> {
    tokio::pin!(stack_finished);
    loop {
        tokio::select! {
                    biased;
                    _ = &mut shutdown_rx => {
                        info!("TUN server shutdown requested");
                        break Ok(());
                    }
                    _result = &mut stack_finished => break unexpected_stack_exit(_result),
                    Some(_result) = tasks.join_next(), if !tasks.is_empty() => {
        let Some(error)=worker_failure(_result) else { continue };
                        // The stack thread may have published its result during this select poll.
                        if let std::task::Poll::Ready(result) = futures::poll!(&mut stack_finished) {
                            break unexpected_stack_exit(result);
                        }
                        break Err(error);
                    },
                }
    }
}

fn worker_failure(result: Result<io::Result<()>, tokio::task::JoinError>) -> Option<io::Error> {
    match result {
        // A closed stack input also ends its handler; use the stack's result.
        Ok(Ok(())) => None,
        Ok(Err(error)) => Some(error),
        Err(error) => Some(io::Error::other(error)),
    }
}

fn unexpected_stack_exit(result: io::Result<()>) -> io::Result<()> {
    result.and_then(|()| Err(io::Error::other("TUN stack stopped unexpectedly")))
}

/// Handle UDP packets from the stack thread.
///
/// Uses the session-based PacketUdpManager which:
/// - Keys sessions by local (app) address, not by destination
/// - Stores the return address in each session
/// - Routes responses using the stored address (no NAT table lookup)
async fn handle_udp_packets(
    udp_handler: UdpHandler,
    route: PacketRoute,
    limits: PacketResourceLimits,
    flow_tasks: TaskTracker,
) -> io::Result<()> {
    info!("Starting UDP handler (session-based)");

    let (reader, writer) = udp_handler.split();
    let manager = PacketUdpManager::new(reader, writer, route, limits, flow_tasks);

    let result = manager.run().await;
    info!("UDP handler stopped");
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::pending, time::Duration};

    #[tokio::test(start_paused = true)]
    async fn relay_shutdown_waits_for_tracked_descendant_after_worker_drop() {
        let (shutdown, shutdown_rx) = oneshot::channel();
        let (parent_guard, parent_dropped) = oneshot::channel::<()>();
        let flow_tasks = TaskTracker::new();
        let mut tasks = JoinSet::new();
        let (child_started, release, child_dropped) =
            spawn_parent(&mut tasks, parent_guard, flow_tasks.clone());
        tokio::time::timeout(Duration::from_secs(1), async {
            child_started.await.unwrap();
            shutdown.send(()).unwrap();
            let supervisor = supervise_relay(shutdown_rx, pending(), tasks, flow_tasks.clone());
            assert_descendant_lifetime(supervisor, parent_dropped, release, child_dropped).await;
            assert!(flow_tasks.is_empty());
        })
        .await
        .expect("relay shutdown did not finish after releasing the descendant");
    }

    type Signal = oneshot::Sender<()>;
    type Notification = oneshot::Receiver<()>;
    fn spawn_parent(
        tasks: &mut JoinSet<io::Result<()>>,
        parent_guard: Signal,
        child_tasks: TaskTracker,
    ) -> (Notification, Signal, Notification) {
        let (child_guard, child_dropped) = oneshot::channel::<()>();
        let (started, child_started) = oneshot::channel();
        let (release, child_release) = oneshot::channel::<()>();
        tasks.spawn(async move {
            let _parent_guard = parent_guard;
            let _child = child_tasks.spawn(async move {
                let _child_guard = child_guard;
                started.send(()).unwrap();
                child_release.await.unwrap();
            });
            pending().await
        });
        (child_started, release, child_dropped)
    }
    async fn assert_descendant_lifetime(
        supervisor: impl Future<Output = io::Result<()>>,
        parent_dropped: Notification,
        release: Signal,
        mut child_dropped: Notification,
    ) {
        tokio::pin!(supervisor);
        tokio::select! {
            _result = &mut supervisor => panic!("relay exited before reaping descendants: {_result:?}"),
            _result = parent_dropped => assert!(_result.is_err()),
        }
        assert!(futures::poll!(&mut supervisor).is_pending());
        assert_eq!(
            child_dropped.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );

        release.send(()).unwrap();
        supervisor.await.unwrap();
        assert_eq!(
            child_dropped.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn worker_failure_stops_relay_and_reaps_sibling_with_stack_live() {
        let (_shutdown, shutdown_rx) = oneshot::channel();
        let (sibling, mut sibling_closed) = oneshot::channel::<()>();
        let tasks = failing_workers(sibling);

        let error = tokio::time::timeout(
            Duration::from_secs(1),
            supervise_relay(shutdown_rx, pending(), tasks, TaskTracker::new()),
        )
        .await
        .unwrap()
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(error.to_string(), "UDP relay failed");
        assert_eq!(
            sibling_closed.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
    }

    fn failing_workers(sibling: Signal) -> JoinSet<io::Result<()>> {
        let (started, sibling_started) = oneshot::channel::<()>();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            let _sibling = sibling;
            started.send(()).unwrap();
            pending().await
        });
        tasks.spawn(async move {
            sibling_started.await.unwrap();
            Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "UDP relay failed",
            ))
        });
        tasks
    }

    #[tokio::test(start_paused = true)]
    async fn closed_worker_input_leaves_stack_failure_as_relay_result() {
        let (_shutdown, shutdown_rx) = oneshot::channel();
        let (closed_worker, worker_finished) = oneshot::channel::<()>();
        let mut tasks = JoinSet::new();
        tasks.spawn(async move {
            closed_worker.send(()).unwrap();
            Ok(())
        });
        let stack_finished = async {
            worker_finished.await.unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
            Err(io::Error::new(io::ErrorKind::InvalidData, "stack failed"))
        };

        let error = supervise_relay(shutdown_rx, stack_finished, tasks, TaskTracker::new())
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "stack failed");
    }

    #[tokio::test]
    async fn stack_failure_takes_precedence_over_consequent_worker_error() {
        let (_shutdown, shutdown_rx) = oneshot::channel();
        let mut tasks = JoinSet::new();
        let worker = tasks.spawn(std::future::ready(Err(io::ErrorKind::BrokenPipe.into())));
        while !worker.is_finished() {
            tokio::task::yield_now().await;
        }
        let stack_finished = delayed_failure();
        let error = supervise_relay(shutdown_rx, stack_finished, tasks, TaskTracker::new())
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(error.to_string(), "stack failed");
    }

    fn delayed_failure() -> impl Future<Output = io::Result<()>> {
        use std::task::Poll;
        let mut polls = 0;
        std::future::poll_fn(move |_| {
            polls += 1;
            match polls {
                1 => Poll::Pending,
                _ => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stack failed",
                ))),
            }
        })
    }
}
