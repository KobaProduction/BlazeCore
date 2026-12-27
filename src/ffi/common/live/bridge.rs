//! Synchronous host boundary. Never hold the service slot while waiting for
//! the asynchronous session owner or invoking host code.
use super::{Command, Request, decode_request, json};
use std::{
    ffi::{CString, c_char, c_long},
    sync::{atomic::Ordering, mpsc},
    time::Duration,
};

pub(crate) fn execute(handle: c_long, input: &[u8]) -> String {
    match submit(handle, input) {
        Ok(report) => report.to_string(),
        Err(status) => json!({"status":status}).to_string(),
    }
}

fn submit(handle: c_long, input: &[u8]) -> Result<serde_json::Value, &'static str> {
    if !super::super::is_lifecycle_thread() {
        return Err("busy");
    }
    if input.len() > 4 * 1024 * 1024 {
        return Err("too_large");
    }
    if let Some(probe) = serde_json::from_slice::<serde_json::Value>(input)
        .ok()
        .and_then(|mut request| request.get_mut("probe").map(serde_json::Value::take))
    {
        return probe_profile(handle, probe);
    }
    let sender = sender(handle)?;
    let command: Command = decode_request(input).ok_or("invalid")?;
    if command.changes.is_some() && input.len() > 65536 {
        return Err("too_large");
    }
    exchange(sender, command)
}

fn sender(handle: c_long) -> Result<tokio::sync::mpsc::Sender<Request>, &'static str> {
    let service = super::super::TUN_SERVICE.get().ok_or("not_running")?;
    let slot = service.try_lock().ok_or("busy")?;
    let active = slot
        .as_ref()
        .filter(|s| s.id == handle && s.running.load(Ordering::Acquire))
        .ok_or("not_running")?;
    active.selection.updates.get().cloned().ok_or("starting")
}

fn exchange(
    sender: tokio::sync::mpsc::Sender<Request>,
    command: Command,
) -> Result<serde_json::Value, &'static str> {
    let (reply, result) = mpsc::sync_channel(1);
    sender
        .try_send(Request { command, reply })
        .map_err(|_| "busy")?;
    result
        .recv_timeout(Duration::from_secs(30))
        .map_err(|err| match err {
            mpsc::RecvTimeoutError::Disconnected => "not_running",
            mpsc::RecvTimeoutError::Timeout => "unknown",
        })
}
fn probe_profile(
    handle: c_long,
    request: serde_json::Value,
) -> Result<serde_json::Value, &'static str> {
    let active = active(handle)?;
    if request.get("member").is_some() {
        let observer = active.selection.observer().ok_or("starting")?;
        return Ok(active.runtime.block_on(
            observer
                .probes
                .profile(&observer.catalog, request.to_string().as_bytes()),
        ));
    }
    offline(&active, &request)
}

fn offline(
    active: &Active,
    request: &serde_json::Value,
) -> Result<serde_json::Value, &'static str> {
    use super::super::MOBILE_WORKERS;
    use crate::tcp::chain_builder::ClientTransportFactory;
    use std::sync::Arc;
    let clock = Arc::default();
    let factory =
        ClientTransportFactory::new(&active.resources, MOBILE_WORKERS, &clock, &active.egress);
    Ok(active
        .runtime
        .block_on(crate::control::probes::profile::execute(
            request.to_string().as_bytes(),
            &factory,
            &[],
        )))
}
struct Active {
    runtime: tokio::runtime::Handle,
    egress: crate::socket_util::EgressSockets,
    resources: std::sync::Arc<crate::resources::ResourceScope>,
    selection: std::sync::Arc<super::SessionSelection>,
}
fn active(handle: c_long) -> Result<Active, &'static str> {
    let service = super::super::TUN_SERVICE.get().ok_or("not_running")?;
    let slot = service.try_lock().ok_or("busy")?;
    let active = slot
        .as_ref()
        .filter(|s| s.running.load(Ordering::Acquire) && handle > 0 && s.id == handle)
        .ok_or("not_running")?;
    Ok(Active {
        runtime: active.runtime.handle().clone(),
        egress: active.egress.clone(),
        resources: active.resources.clone(),
        selection: active.selection.clone(),
    })
}
/// Apply one UTF-8 JSON command to a live embedded session off the runtime
/// thread. Zero returns an owned JSON report (including a rejected command);
/// check its status. Nonzero returns no report. After an unknown status,
/// query the current status before retrying.
///
/// # Safety
/// request must be readable for len bytes (at most 4 MiB). output must be
/// writable and aligned, and must not alias request. Free the report exactly
/// once with blazecore_free_runtime_json.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blazecore_runtime_config(
    handle: c_long,
    request: *const u8,
    len: usize,
    output: *mut *mut c_char,
) -> i32 {
    if output.is_null() {
        return 1;
    }
    // SAFETY: the host supplies a writable pointer as documented above.
    unsafe { output.write(std::ptr::null_mut()) };
    if request.is_null() || len == 0 || len > 4 * 1024 * 1024 {
        return 1;
    }
    // SAFETY: the host guarantees this bounded slice for the duration of this call.
    let bytes = unsafe { std::slice::from_raw_parts(request, len) };
    let Ok(result) = CString::new(execute(handle, bytes)) else {
        return 2;
    };
    // SAFETY: ownership passes to the host only after successful encoding.
    unsafe { output.write(result.into_raw()) };
    0
}

/// Release a response allocated by blazecore_runtime_config.
///
/// # Safety
/// The pointer must be null or a live original response from this library.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blazecore_free_runtime_json(output: *mut c_char) {
    if !output.is_null() {
        // SAFETY: the host returns the original allocation exactly once.
        drop(unsafe { CString::from_raw(output) });
    }
}
