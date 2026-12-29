use log::{Level, Record};
use std::{fmt, io, panic::Location, time::Duration};

use super::{ApiReloadOutcome, ControlService, Mode, Operation, ReloadTrigger};

// Only bounded process records opt into verbose release logging.
// Keep log's release_max_level_info for the data path and dependencies.
#[track_caller]
fn verbose(level: Level, args: fmt::Arguments<'_>) {
    if level > log::max_level() {
        return;
    }
    let record = Record::builder()
        .args(args)
        .level(level)
        .target(module_path!())
        .module_path_static(Some(module_path!()))
        .line(Some(Location::caller().line()))
        .build();
    let logger = log::logger();
    if logger.enabled(record.metadata()) {
        logger.log(&record);
    }
}

fn api_source(operation: &Operation) -> &'static str {
    match operation {
        Operation::Files => "api_files",
        Operation::Inspect => "api_inspect",
        Operation::Save => "api_save",
        Operation::Change(_, Mode::Apply) => "api_apply",
        Operation::Change(_, Mode::Switch(_)) => "api_switch",
        Operation::Change(_, Mode::Preview) => "api_preview",
        Operation::Change(_, Mode::Validate) => "api_validate",
    }
}

impl ReloadTrigger {
    pub(super) fn report_request(&self) -> &'static str {
        let origin = self.origin();
        verbose(Level::Trace, format_args!("reload.request source={origin}"));
        origin
    }

    fn origin(&self) -> &'static str {
        match self {
            Self::Signal => "signal",
            Self::RemoteRules => "remote_rules",
            Self::Watch => "watch",
            Self::NetworkRecovery(_) => "network_recovery",
            Self::Api(request) => api_source(&request.operation),
        }
    }

    pub(super) fn complete_request(self, origin: &str, outcome: ApiReloadOutcome) {
        match &outcome {
            ApiReloadOutcome::Report(_) => {
                verbose(Level::Trace, format_args!("reload.report source={origin}"))
            }
            ApiReloadOutcome::RestartRequired(_) => {
                log::warn!("reload.restart_required source={origin}")
            }
            ApiReloadOutcome::Rejected => log::warn!("reload.rejected source={origin} phase=input"),
            ApiReloadOutcome::Stale => log::warn!("reload.stale source={origin}"),
            ApiReloadOutcome::Applied(_) => {}
        }
        self.notify(outcome);
    }
}

impl super::Reload {
    pub(super) fn report_start(&self) {
        verbose(
            Level::Debug,
            format_args!(
                "reload.start source={} files={}",
                self.origin, self.from_files
            ),
        );
    }

    pub(super) fn rolled_back(self) {
        log::error!(
            "reload.rolled_back source={} activation failed, previous generation restored",
            self.origin
        );
        self.trigger.notify(ApiReloadOutcome::Rejected);
    }
}

pub(in crate::process) fn start(options: &super::RunOptions) {
    log::info!("runtime.start preparing listeners and network resources");
    verbose(
        Level::Debug,
        format_args!(
            "runtime.options workers={} config_count={} watch={}",
            options.workers.get(),
            options.paths.len(),
            !options.no_reload,
        ),
    );
}

pub(in crate::process) fn finish(
    result: io::Result<()>,
    cleanup: io::Result<()>,
    elapsed: Duration,
) -> io::Result<()> {
    let ms = elapsed.as_millis();
    let failure = cleanup.as_ref().err().map(|error| error.kind());
    let result = crate::process::finish_process(result, cleanup);
    match &result {
        Ok(()) => log::info!("runtime.stopped uptime_ms={ms}"),
        Err(error) => log::error!(target: "blazecore::critical",
            "runtime.failed uptime_ms={ms} error_kind={:?} cleanup_error={failure:?}", error.kind()),
    }
    result
}

pub(in crate::process) async fn allow_log_delivery(control: Option<&ControlService>) {
    if let Some(service) = control
        && service.runtime.logs.has_readers()
    {
        // Give streaming tasks a final turn before cancellation, even with a stalled reader.
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::logging::test_capture::Capture;
    use crate::process::reload_requests::Request;

    #[test]
    fn cleanup_failure_is_terminal_and_redacted() {
        let capture = Capture::new();
        let cleanup = Err(io::Error::new(io::ErrorKind::PermissionDenied, "secret"));
        assert!(finish(Ok(()), cleanup, Duration::from_millis(7)).is_err());
        let logs = capture.finish();
        assert!(logs.contains("runtime.failed uptime_ms=7"));
        assert!(logs.contains("cleanup_error=Some(PermissionDenied)"));
        assert!(!logs.contains("runtime.stopped"));
        assert!(!logs.contains("secret"));
    }

    #[test]
    fn clean_exit_reports_stopped_once() {
        let capture = Capture::new();
        finish(Ok(()), Ok(()), Duration::ZERO).unwrap();
        assert_eq!(capture.finish().trim(), "runtime.stopped uptime_ms=0");
    }

    fn api_files() -> (
        ReloadTrigger,
        tokio::sync::oneshot::Receiver<ApiReloadOutcome>,
    ) {
        let (reply, rx) = tokio::sync::oneshot::channel();
        let trigger = ReloadTrigger::Api(Request {
            expected_generation: 1,
            operation: Operation::Files,
            reply,
        });
        (trigger, rx)
    }

    #[test]
    fn api_file_reload_is_distinct_from_watcher_and_is_not_a_staged_edit() {
        let (mut trigger, mut rx) = api_files();
        let capture = Capture::new();
        let origin = trigger.report_request();
        let input = trigger.take_input();
        let reload = super::super::Reload::new(trigger, Default::default(), &input, origin);
        assert!(reload.from_files && !reload.staged);
        reload.report_start();
        reload
            .trigger
            .complete_request(origin, ApiReloadOutcome::Rejected);
        assert!(matches!(rx.try_recv(), Ok(ApiReloadOutcome::Rejected)));
        ReloadTrigger::Watch.report_request();
        let logs = capture.finish();
        assert!(logs.contains("reload.request source=watch"));
        assert!(logs.contains("reload.start source=api_files files=true"));
        assert!(logs.contains("reload.rejected source=api_files phase=input"));
    }
}
