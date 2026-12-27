use super::*;
use blazecore_application::runtime;
use blazecore_domain::runtime::Replacement;
use std::{
    collections::VecDeque,
    sync::{Mutex, Weak},
};
use tokio::sync::oneshot::{self, error::TryRecvError};

use crate::tun::TunTask;

const REDIRECT_ERROR: &str = "injected managed REDIRECT startup failure";

struct CaptureProbe {
    starts: usize,
    workers: VecDeque<TunTask>,
    retired: oneshot::Receiver<()>,
    rejected: oneshot::Receiver<()>,
}

struct WorkerStop {
    requested: oneshot::Receiver<()>,
    finish: oneshot::Sender<()>,
}

async fn ready_worker() -> (TunTask, WorkerStop, oneshot::Receiver<()>) {
    let (entered, ready) = oneshot::channel();
    let (shutdown, stop) = oneshot::channel();
    let (acknowledge, requested) = oneshot::channel();
    let (finish, allow_exit) = oneshot::channel();
    let (completed, stopped) = oneshot::channel();
    let task = tokio::spawn(async move {
        entered.send(()).unwrap();
        stop.await.unwrap();
        acknowledge.send(()).unwrap();
        allow_exit.await.unwrap();
        completed.send(()).unwrap();
        Ok(())
    });
    ready.await.unwrap();
    let worker = TunTask::cooperative(shutdown, task);
    (worker, WorkerStop { requested, finish }, stopped)
}

async fn finish_worker(stop: WorkerStop, probe: &Weak<Mutex<CaptureProbe>>, starts: usize) {
    stop.requested.await.unwrap();
    assert_eq!(probe.upgrade().unwrap().lock().unwrap().starts, starts);
    stop.finish.send(()).unwrap();
}

pub(super) async fn reload() {
    let directory = tempfile::tempdir().unwrap();
    let paths = write_reload_config(&directory);
    let mut previous = prepare(&paths, None).await.unwrap();
    let mut candidate = prepare(&paths, Some(&previous)).await.unwrap();
    configure(&mut previous, &mut candidate);
    let (mut workers, retained) = attach(&mut previous, &mut candidate).await;
    let mut running = RunningServers::default();
    Box::pin(running.start(&mut previous)).await.unwrap();
    assert_eq!(running.tun.len(), 1);
    replace(
        &mut running,
        &mut previous,
        &mut candidate,
        &mut workers,
        &retained,
    )
    .await;
    shutdown(running, previous, candidate, workers, retained).await;
}

fn write_reload_config(directory: &tempfile::TempDir) -> [String; 1] {
    let path = directory.path().join("config.json");
    std::fs::write(&path, socks_document("127.0.0.1:0").to_string()).unwrap();
    [path.to_str().unwrap().to_owned()]
}
fn configure(previous: &mut PreparedServers, candidate: &mut PreparedServers) {
    let capture = inbound_document(
        json!({"sniff": false, "tun": {
            "device_name": "capture-probe", "auto_route": true, "auto_dns": false,
            "addresses": ["192.0.2.181/30"], "route_address": ["198.51.100.211/32"],
            "bootstrap_dns": ["203.0.113.53:53"]
        }}),
        json!({"default": {"type": "reject"}}),
    );
    let raw = config::load_config_str(&capture.to_string()).unwrap();
    let mut compiled = config::create_server_configs(raw).unwrap();
    let ResolvedConfig::TunServer(mut tun) = compiled.configs.remove(0) else {
        panic!("expected managed TUN config");
    };
    previous.validated.configs = vec![ResolvedConfig::TunServer(tun.clone())];
    tun.sniff = true;
    candidate.validated.configs = vec![ResolvedConfig::TunServer(tun)];
}
struct Workers {
    initial_stop: Option<WorkerStop>,
    partial_stop: Option<WorkerStop>,
    restored_stop: WorkerStop,
    restored_stopped: oneshot::Receiver<()>,
}
type Probe = Weak<Mutex<CaptureProbe>>;
async fn attach(
    previous: &mut PreparedServers,
    candidate: &mut PreparedServers,
) -> (Workers, Probe) {
    // The fake supplies already-ready workers. Real driver readiness is exercised separately.
    let (initial, initial_stop, retired) = ready_worker().await;
    let (partial, partial_stop, rejected) = ready_worker().await;
    let (restored, restored_stop, restored_stopped) = ready_worker().await;
    let probe = Arc::new(Mutex::new(CaptureProbe {
        starts: 0,
        workers: VecDeque::from([initial, partial, restored]),
        retired,
        rejected,
    }));
    let retained = install(probe, previous, candidate);
    let workers = Workers {
        initial_stop: Some(initial_stop),
        partial_stop: Some(partial_stop),
        restored_stop,
        restored_stopped,
    };
    (workers, retained)
}

fn install(
    probe: Arc<Mutex<CaptureProbe>>,
    previous: &mut PreparedServers,
    candidate: &mut PreparedServers,
) -> Probe {
    let retained = Arc::downgrade(&probe);
    let attachment = crate::desktop::CaptureAttachment::for_test(move |tun, tasks| {
        start(&mut probe.lock().unwrap(), &tun, tasks)
    });
    previous.services.capture = Some(attachment.clone());
    candidate.services.capture = Some(attachment);
    retained
}
fn start(
    probe: &mut CaptureProbe,
    tun: &crate::config::ResolvedTunConfig,
    tasks: &mut Vec<TunTask>,
) -> io::Result<()> {
    let attempt = probe.starts;
    let is_candidate = attempt == 1;
    assert!(tun.auto_route);
    assert_eq!(tun.sniff, is_candidate);
    assert!(tasks.is_empty());
    if is_candidate {
        assert_eq!(probe.retired.try_recv(), Ok(()));
    }
    if attempt == 2 {
        assert_eq!(probe.rejected.try_recv(), Ok(()));
    }

    tasks.push(probe.workers.pop_front().expect("unexpected TUN start"));
    probe.starts += 1;
    if is_candidate {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, REDIRECT_ERROR));
    }
    Ok(())
}
async fn replace(
    running: &mut RunningServers,
    previous: &mut PreparedServers,
    candidate: &mut PreparedServers,
    workers: &mut Workers,
    retained: &Probe,
) {
    let mut effects = ReloadEffects::default();
    Box::pin(runtime::reserve(&mut effects, previous, candidate, running))
        .await
        .unwrap();
    // Keep the worker restart and rollback state out of the join's stack frame.
    let replacement = Box::pin(runtime::replace(&mut effects, previous, candidate, running));
    let (replacement, ()) = tokio::join!(replacement, async {
        finish_worker(workers.initial_stop.take().unwrap(), retained, 1).await;
        finish_worker(workers.partial_stop.take().unwrap(), retained, 2).await;
    });
    verify(
        replacement,
        retained,
        running,
        &mut workers.restored_stopped,
    );
}
fn verify(
    replacement: Replacement<io::Error>,
    retained: &Probe,
    running: &RunningServers,
    restored_stopped: &mut oneshot::Receiver<()>,
) {
    let Replacement::Restored(error) = replacement else {
        panic!("partially started capture candidate must restore the previous generation");
    };
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(error.to_string(), REDIRECT_ERROR);
    assert_eq!(retained.upgrade().unwrap().lock().unwrap().starts, 3);
    assert_eq!(running.tun.len(), 1);
    assert_eq!(restored_stopped.try_recv(), Err(TryRecvError::Empty));
}
async fn shutdown(
    mut running: RunningServers,
    previous: PreparedServers,
    candidate: PreparedServers,
    workers: Workers,
    retained: Probe,
) {
    let Workers {
        restored_stop,
        mut restored_stopped,
        ..
    } = workers;
    let configurations = [&previous, &candidate];
    let (shutdown, ()) = tokio::join!(
        Box::pin(running.shutdown(&configurations)),
        finish_worker(restored_stop, &retained, 3),
    );
    shutdown.unwrap();
    assert_eq!(restored_stopped.try_recv(), Ok(()));
    assert!(retained.upgrade().is_some());
    drop(candidate);
    assert!(retained.upgrade().is_some());
    drop(previous);
    assert!(retained.upgrade().is_none());
}
