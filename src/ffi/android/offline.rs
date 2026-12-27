//! Unprivileged profile measurement. No service handles, VPN commands or listeners.
use super::{common, config_text};
use crate::{
    control::probes::profile, resources::ResourceScope, socket_util::EgressSockets,
    tcp::chain_builder::ClientTransportFactory, thread_util::WorkerCount,
};
use jni::{
    EnvUnowned, Outcome,
    objects::{JClass, JString},
};
use std::{
    io,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    runtime::{Builder, Runtime},
    sync::Semaphore,
};

struct ProbeEngine {
    runtime: Runtime,
    resources: Arc<ResourceScope>,
}

static RUNTIME: OnceLock<io::Result<ProbeEngine>> = OnceLock::new();
static SLOTS: Semaphore = Semaphore::const_new(16);
const BUSY: &str = r#"{"status":"busy"}"#;
/// Only a bounded, typed profile request can be measured. A service start
/// invalidates an offline measurement, including any result already in flight.
fn measure(request: &str) -> io::Result<String> {
    if request.len() > 4 * 1024 * 1024
        || !common::is_lifecycle_thread()
        || common::is_service_running()
    {
        return Ok(BUSY.into());
    }
    let Ok(_slot) = SLOTS.try_acquire() else {
        return Ok(BUSY.into());
    };
    let engine = engine()?;
    execute(engine, request)
}
fn engine() -> io::Result<&'static ProbeEngine> {
    RUNTIME
        .get_or_init(|| {
            let runtime = Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()?;
            Ok(ProbeEngine {
                runtime,
                resources: common::mobile_resources()?,
            })
        })
        .as_ref()
        .map_err(|error| io::Error::from(error.kind()))
}
fn execute(engine: &ProbeEngine, request: &str) -> io::Result<String> {
    let clock = Arc::default();
    let factory = ClientTransportFactory::new(
        &engine.resources,
        WorkerCount::new(2),
        &clock,
        &EgressSockets::Standalone,
    );
    engine.runtime.block_on(async {
        let work = profile::execute(request.as_bytes(), &factory, &[]);
        tokio::pin!(work);
        let mut poll = tokio::time::interval(Duration::from_millis(50));
        loop {
            tokio::select! {
                result = &mut work => return Ok(if common::is_service_running() { BUSY.into() } else { result.to_string() }),
                _ = poll.tick() => if common::is_service_running() { return Ok(BUSY.into()); }
            }
        }
    })
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_blazecore_BlazeCoreNative_offlineProbe<'local>(
    mut unowned: EnvUnowned<'local>,
    _class: JClass<'local>,
    input: JString<'local>,
) -> JString<'local> {
    let result = unowned
        .with_env(|env| -> Result<_, Box<dyn std::error::Error>> {
            let request = config_text(env, &input)?;
            Ok(env.new_string(measure(&request)?)?)
        })
        .into_outcome();
    match result {
        Outcome::Ok(value) => value,
        _ => JString::null(),
    }
}
