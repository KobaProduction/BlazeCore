//! Serialize selector writes and automatic probes across generation changes.
use std::collections::VecDeque;
use std::io;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Weak};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;

use super::{ActiveGeneration, Command, ControlRuntime, Generation, Reply, SelectionCommand};
use crate::control::selection::{SelectionOwner, SelectionView};

async fn stop_automatic(task: Option<AbortOnDropHandle<()>>) {
    if let Some(task) = task {
        task.abort();
        let _ = task.await;
    }
}

async fn begin_owner_activation(
    owner: &mut SelectionOwner,
    runtime: &Weak<ControlRuntime>,
    view: &SelectionView,
    paused: &mut bool,
    automatic: &mut Option<AbortOnDropHandle<()>>,
) -> io::Result<()> {
    owner.reconcile(view)?;
    *paused = true;
    if let Some(runtime) = runtime.upgrade() {
        let mut active = runtime.active.write();
        active.ready = false;
        runtime.activating.store(true, Ordering::Release);
        runtime.cancel_probes();
    }
    stop_automatic(automatic.take()).await;
    Ok(())
}

fn restart_automatic(runtime: &Weak<ControlRuntime>) -> Option<AbortOnDropHandle<()>> {
    let runtime = runtime.upgrade()?;
    let generation = runtime.generation();
    runtime.activating.store(false, Ordering::Release);
    let generation = generation.ok()?;
    if generation.catalog.selection.automatic.0.is_empty() {
        return None;
    }
    Some(AbortOnDropHandle::new(tokio::spawn(
        crate::control::probes::run_automatic(
            Arc::downgrade(&runtime),
            generation,
            runtime.probe_epoch(),
        ),
    )))
}

fn publish_generation(
    owner: &mut SelectionOwner,
    runtime: &Weak<ControlRuntime>,
    generation: Arc<Generation>,
    reply: Reply,
) {
    let result = owner.activate(generation.catalog.selection.clone());
    if result.is_ok()
        && let Some(runtime) = runtime.upgrade()
    {
        let mut active = runtime.active.write();
        runtime.cancel_probes();
        *active = ActiveGeneration {
            generation: Some(generation),
            ready: false,
        };
    }
    let _ = reply.send(result);
}

async fn select_member(
    mut owner: SelectionOwner,
    runtime: &Weak<ControlRuntime>,
    selection: SelectionCommand,
) -> Option<SelectionOwner> {
    if !current_generation(runtime, selection.generation) {
        let error = io::Error::new(
            io::ErrorKind::WouldBlock,
            "generation changed; refetch before selecting",
        );
        let _ = selection.reply.send(Err(error));
        return Some(owner);
    }
    let (group, member) = (selection.group, selection.member);
    let preserve = selection.preserve;
    // File sync must not block a Tokio worker or the forwarding tasks on it.
    let (owner, result) = tokio::task::spawn_blocking(move || {
        let result = owner.select_with_policy(&group, &member, preserve);
        (owner, result)
    })
    .await
    .ok()?;
    let _ = selection.reply.send(result);
    Some(owner)
}
fn current_generation(runtime: &Weak<ControlRuntime>, generation: u64) -> bool {
    runtime.upgrade().is_some_and(|runtime| {
        runtime
            .generation()
            .is_ok_and(|active| active.id == generation)
    })
}

async fn await_owner_command(
    receiver: &mut mpsc::Receiver<Command>,
    automatic: &mut Option<AbortOnDropHandle<()>>,
    shutdown: &CancellationToken,
) -> Option<Command> {
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return None,
            _command = receiver.recv() => return _command,
            _result = async { automatic.as_mut().unwrap().await }, if automatic.is_some() => {
                *automatic = None;
                if let Err(error) = _result {
                    log::error!("Automatic group probe supervisor stopped: {error}");
                }
            }
        }
        if shutdown.is_cancelled() {
            return None;
        }
    }
}

pub(super) async fn run_owner(
    mut owner: SelectionOwner,
    mut receiver: mpsc::Receiver<Command>,
    runtime: Weak<ControlRuntime>,
    shutdown: CancellationToken,
) {
    let mut queue = OwnerQueue::default();
    while !shutdown.is_cancelled() {
        let Some(command) = queue.next(&runtime, &mut receiver, &shutdown).await else {
            break;
        };
        let Some(next) = queue.dispatch(owner, &runtime, command).await else {
            break;
        };
        owner = next;
    }
    stop_automatic(queue.automatic).await;
}
#[derive(Default)]
struct OwnerQueue {
    paused: bool,
    pending: VecDeque<SelectionCommand>,
    automatic: Option<AbortOnDropHandle<()>>,
}
impl OwnerQueue {
    async fn next(
        &mut self,
        runtime: &Weak<ControlRuntime>,
        receiver: &mut mpsc::Receiver<Command>,
        shutdown: &CancellationToken,
    ) -> Option<Command> {
        if !self.paused
            && let Some(mut selection) = self.pending.pop_front()
        {
            selection.generation = runtime
                .upgrade()
                .and_then(|runtime| runtime.generation().ok())
                .map(|generation| generation.id)
                .unwrap_or(0);
            Some(Command::Select(selection))
        } else {
            await_owner_command(receiver, &mut self.automatic, shutdown).await
        }
    }
    async fn dispatch(
        &mut self,
        mut owner: SelectionOwner,
        runtime: &Weak<ControlRuntime>,
        command: Command,
    ) -> Option<SelectionOwner> {
        match command {
            Command::Prepare(view, reply) => {
                let _ = reply.send(owner.reconcile(&view));
            }
            Command::Begin(view, reply) => self.begin(&mut owner, runtime, &view, reply).await,
            Command::Publish(generation, reply) => {
                publish_generation(&mut owner, runtime, generation, reply)
            }
            Command::Resume(reply) => self.resume(runtime, reply).await,
            Command::Select(selection) if self.paused => self.pending.push_back(selection),
            Command::Select(selection) => return select_member(owner, runtime, selection).await,
        }
        Some(owner)
    }
    async fn begin(
        &mut self,
        owner: &mut SelectionOwner,
        runtime: &Weak<ControlRuntime>,
        view: &SelectionView,
        reply: Reply,
    ) {
        let result =
            begin_owner_activation(owner, runtime, view, &mut self.paused, &mut self.automatic)
                .await;
        let _ = reply.send(result);
    }
    async fn resume(&mut self, runtime: &Weak<ControlRuntime>, reply: Reply) {
        self.paused = false;
        stop_automatic(self.automatic.take()).await;
        self.automatic = restart_automatic(runtime);
        let _ = reply.send(Ok(()));
    }
}
