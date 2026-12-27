//! One authenticated local control lease. EOF retains filters and ownership state.
use super::{
    engine::Engine,
    loader, pipe,
    protocol::{self, Reply, Request},
    state,
};
use std::io;
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio_util::sync::CancellationToken;
pub(super) async fn recover() -> io::Result<Option<Engine>> {
    let journal = state::Journal::open(&loader::system_directory()?)?;
    let stored = journal.load()?;
    drop(journal);
    match stored {
        Some(record) => Engine::restore(record.plan.validate_ipc()?).await,
        None => Ok(None),
    }
}
pub(super) async fn run(
    mut pipe: NamedPipeServer,
    mut engine: Option<Engine>,
    stop: CancellationToken,
    next: impl Fn() -> io::Result<NamedPipeServer>,
) -> io::Result<()> {
    loop {
        tokio::select! {
            biased;
            _ = stop.cancelled() => break,
            _connected = pipe.connect() => _connected?,
        }
        serve_client(&mut pipe, &mut engine, &stop).await;
        if stop.is_cancelled() {
            break;
        }
        pipe = next()?;
    }
    if let Some(engine) = &mut engine {
        engine.deactivate()?; // SCM/BFE cancellation retains persistent protection.
    }
    pipe::disconnect(&pipe)
}
async fn serve_client(
    pipe: &mut NamedPipeServer,
    engine: &mut Option<Engine>,
    stop: &CancellationToken,
) {
    if let Err(error) = serve(pipe, engine, stop).await {
        log::warn!("native guard control disconnected; protection retained: {error}");
    }
    quiesce_client(engine);
}

fn quiesce_client(engine: &mut Option<Engine>) {
    if let Some(current) = engine
        && let Err(error) = current.deactivate()
    {
        log::error!("native client EOF quiesced guard but owned DOWN could not finish: {error}");
    }
}
async fn serve(
    pipe: &mut NamedPipeServer,
    engine: &mut Option<Engine>,
    stop: &CancellationToken,
) -> io::Result<()> {
    let request =
        protocol::timeout(protocol::CONTROL_TIMEOUT, protocol::read::<Request>(pipe)).await?;
    let result = prepare(request, engine).await;
    reply(pipe, &result).await?;
    result?;
    loop {
        let request = tokio::select! {
            biased;
            _ = stop.cancelled() => return Ok(()),
            _request = protocol::timeout(protocol::CONTROL_TIMEOUT, protocol::read::<Request>(pipe)) => _request?,
        };
        if handle_request(pipe, engine, request).await? {
            return Ok(());
        }
    }
}
async fn handle_request(
    pipe: &mut NamedPipeServer,
    engine: &mut Option<Engine>,
    request: Request,
) -> io::Result<bool> {
    let release = matches!(request, Request::Release);
    let current = engine
        .as_mut()
        .ok_or_else(|| io::Error::other("native guard generation missing"))?;
    let result = dispatch(current, request);
    let failed = result.is_err();
    if release && !failed {
        *engine = None;
    }
    reply(pipe, &result).await?;
    if failed {
        return Err(io::Error::other(
            "native guard request failed; persistent protection retained",
        ));
    }
    Ok(release)
}
fn dispatch(current: &mut Engine, request: Request) -> io::Result<()> {
    match request {
        Request::Activate => current.activate(),
        Request::Verify => current.reconcile(),
        Request::Deactivate => current.deactivate(),
        Request::Release => current.release(),
        Request::Prepare(_) => Err(io::Error::other("duplicate native generation prepare")),
    }
}
async fn reply(pipe: &mut NamedPipeServer, result: &io::Result<()>) -> io::Result<()> {
    protocol::write(
        pipe,
        &Reply {
            error: result.as_ref().err().map(ToString::to_string),
        },
    )
    .await
}

async fn prepare(request: Request, engine: &mut Option<Engine>) -> io::Result<()> {
    let Request::Prepare(plan) = request else {
        return Err(io::Error::other(
            "native guard first request must prepare a generation",
        ));
    };
    let plan = plan.validate_ipc()?;
    if let Some(current) = engine.as_ref() {
        if !current.same_settings(&plan) {
            return Err(io::Error::other(
                "another native guard generation owns this service",
            ));
        }
    } else {
        *engine = Some(Engine::prepare(plan).await?);
    }
    Ok(())
}
