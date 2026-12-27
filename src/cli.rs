mod generators;
mod usage;
use generators::run_generator;
use log::debug;
use std::sync::Arc;
use std::time::Instant;
use tokio::runtime::Builder;
use usage::print_usage_and_exit;

use crate::thread_util::WorkerCount;
use crate::{logging, process, uuid_util};

mod anti_dpi_probe;
mod outbound_capabilities;
mod tendns_generator;

pub fn main() {
    #[cfg(windows)]
    if let Some(status) = windows_service_command() {
        std::process::exit(status);
    }
    std::process::exit(run(
        #[cfg(unix)]
        false,
    ));
}

/// Standalone Unix binary entry point.
///
/// # Safety
///
/// The launcher must transfer exclusive ownership of each descriptor named by
/// `--inherit-tun-fd`. Run at process entry before installing any owners or
/// creating other descriptors or threads.
#[cfg(unix)]
#[doc(hidden)]
pub unsafe fn standalone_main() {
    std::process::exit(run(true));
}

#[cfg(windows)]
fn windows_service_command() -> Option<i32> {
    let mut args = std::env::args().skip(1);
    let command = args.next()?;
    let runner = match command.as_str() {
        "windows-tun-service" => crate::desktop::run_tun_service,
        "windows-native-guard-service" => crate::desktop::run_native_guard_service,
        _ => return None,
    };
    let (Some(sid), None) = (args.next(), args.next()) else {
        eprintln!("{command} expects one Windows operator SID");
        return Some(1);
    };
    Some(match runner(&sid) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{command}: {error}");
            1
        }
    })
}

struct FileLogShutdownGuard {
    writers: Vec<Arc<logging::FileLogWriter>>,
}

impl Drop for FileLogShutdownGuard {
    fn drop(&mut self) {
        let deadline = Instant::now() + logging::FILE_LOG_FLUSH_TIMEOUT;
        for writer in &self.writers {
            let _ = writer.shutdown_timeout(deadline.saturating_duration_since(Instant::now()));
        }
    }
}

#[derive(Default)]
struct Options {
    arg0: String,
    args: Vec<String>,
    num_threads: usize,
    dry_run: bool,
    no_reload: bool,
    explicit_config: bool,
    log_files: Vec<String>,
    #[cfg(unix)]
    inherited_tun_fds: Vec<std::os::fd::RawFd>,
}

fn parse_options(
    arg0: String,
    mut args: Vec<String>,
    #[cfg(unix)] standalone: bool,
) -> Option<Options> {
    let explicit_config = normalize_command(&mut args);
    let mut options = Options {
        arg0,
        explicit_config,
        ..Options::default()
    };
    while !args.is_empty() && args[0].starts_with('-') {
        let flag = args.remove(0);
        if print_information(&flag) {
            return None;
        }
        options.parse_flag(
            &flag,
            &mut args,
            #[cfg(unix)]
            standalone,
        );
    }
    options.args.append(&mut args);
    Some(options)
}
fn normalize_command(args: &mut Vec<String>) -> bool {
    match args.first().map(String::as_str) {
        Some("run") => {
            args.remove(0);
            true
        }
        Some("check") => {
            args[0] = "--dry-run".into();
            false
        }
        Some("version") => {
            args[0] = "--version".into();
            false
        }
        _ => false,
    }
}
fn print_information(flag: &str) -> bool {
    match flag {
        "-V" => {
            println!("BlazeCore {}", env!("BLAZECORE_VERSION"));
        }
        "--licenses" => {
            use std::io::Write;
            std::io::stdout()
                .write_all(&crate::BLAZECORE_NOTICES)
                .unwrap();
        }
        "--version" => {
            println!("BlazeCore {}", env!("BLAZECORE_VERSION"));
            println!("target: {}", env!("BLAZECORE_TARGET"));
            println!("compiler: {}", env!("BLAZECORE_COMPILER"));
        }
        _ => return false,
    }
    true
}
impl Options {
    fn parse_flag(&mut self, flag: &str, args: &mut Vec<String>, #[cfg(unix)] standalone: bool) {
        let arg0 = &self.arg0;
        match flag {
            "--config" | "-c" => self.take_config(args),
            "--threads" | "-t" => self.num_threads = threads(args, arg0),
            "--log-file" | "-l" => self
                .log_files
                .push(take_option_value(args, arg0, "log-file")),
            #[cfg(unix)]
            "--inherit-tun-fd" => self.take_tun(args, standalone),
            "--dry-run" | "-d" => self.dry_run = true,
            "--no-reload" => self.no_reload = true,
            other => {
                eprintln!("Invalid argument: {other}");
                print_usage_and_exit(arg0);
            }
        }
    }
    fn take_config(&mut self, args: &mut Vec<String>) {
        if args
            .first()
            .is_none_or(|path| path.is_empty() || path.starts_with('-'))
        {
            eprintln!("Missing configuration path.");
            print_usage_and_exit(&self.arg0);
        }
        self.explicit_config = true;
        self.args.push(args.remove(0));
    }
    #[cfg(unix)]
    fn take_tun(&mut self, args: &mut Vec<String>, standalone: bool) {
        if let Err(error) = take_inherit_tun_option(args, &mut self.inherited_tun_fds, standalone) {
            eprintln!("{error}");
            print_usage_and_exit(&self.arg0);
        }
    }
}
fn threads(args: &mut Vec<String>, arg0: &str) -> usize {
    take_option_value(args, arg0, "threads")
        .parse()
        .unwrap_or_else(|error| {
            eprintln!("Invalid thread count: {error}");
            print_usage_and_exit(arg0);
        })
}

fn take_option_value(args: &mut Vec<String>, arg0: &str, option: &str) -> String {
    if args.is_empty() {
        eprintln!("Missing {option} argument.");
        print_usage_and_exit(arg0);
    }
    args.remove(0)
}

#[cfg(unix)]
fn take_inherit_tun_option(
    args: &mut Vec<String>,
    declared: &mut Vec<std::os::fd::RawFd>,
    standalone: bool,
) -> Result<(), String> {
    if !standalone {
        return Err("--inherit-tun-fd is only available in the standalone executable".into());
    }
    let fd = args
        .first()
        .and_then(|arg| arg.parse::<std::os::fd::RawFd>().ok())
        .ok_or_else(|| "--inherit-tun-fd requires a nonnegative descriptor number".to_owned())?;
    if fd < 0 || matches!(fd, 1 | 2) {
        return Err(format!("Cannot take descriptor {fd} with --inherit-tun-fd"));
    }
    if declared.contains(&fd) {
        return Err(format!("Duplicate --inherit-tun-fd descriptor {fd}"));
    }
    args.remove(0);
    declared.push(fd);
    Ok(())
}

#[cfg(unix)]
fn claim_inherited_tun_fds(options: &Options) -> std::io::Result<process::InheritedTunFds> {
    use std::io;

    let mut inherited = process::InheritedTunFds::default();
    if options.dry_run && !options.inherited_tun_fds.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--inherit-tun-fd requires a running configuration",
        ));
    }
    for &fd in &options.inherited_tun_fds {
        inherited.insert(fd, claim_fd(fd)?);
    }
    Ok(inherited)
}

#[cfg(unix)]
fn claim_fd(fd: std::os::fd::RawFd) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::io;
    use std::os::fd::{FromRawFd, OwnedFd};
    // F_GETFD checks availability. The standalone launch contract supplies ownership.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & libc::FD_CLOEXEC != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("TUN descriptor {fd} was not inherited"),
        ));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn initialize_logging(log_files: &[String]) -> Result<FileLogShutdownGuard, ()> {
    let directives = logging::resolve_directives();
    let mut writers: Vec<Box<dyn logging::LogWriter>> = Vec::new();
    let mut file_log_guard = FileLogShutdownGuard {
        writers: Vec::new(),
    };
    writers.push(Box::new(crate::control::logs::Writer));

    if log_files.is_empty() || log_files.iter().any(|p| p == "-") {
        writers.push(Box::new(logging::StderrWriter));
    }
    add_log_files(log_files, &mut writers, &mut file_log_guard)?;

    if let Err(error) = logging::init_multi_logger(writers, directives) {
        eprintln!("Failed to initialize logger: {error}");
        return Err(());
    }
    Ok(file_log_guard)
}

fn add_log_files(
    log_files: &[String],
    writers: &mut Vec<Box<dyn logging::LogWriter>>,
    file_log_guard: &mut FileLogShutdownGuard,
) -> Result<(), ()> {
    for path in log_files {
        if path == "-" {
            continue;
        }
        match logging::FileLogWriter::new(path) {
            Ok(writer) => {
                let writer = Arc::new(writer);
                file_log_guard.writers.push(writer.clone());
                writers.push(Box::new(writer));
            }
            Err(e) => {
                eprintln!("Failed to open log file {path}: {e}");
                return Err(());
            }
        }
    }
    Ok(())
}

fn run(#[cfg(unix)] standalone: bool) -> i32 {
    let mut argv = std::env::args();
    let arg0 = argv.next().unwrap();
    let args: Vec<_> = argv.collect();
    if let Some(status) = outbound_capabilities::command(&args) {
        return status;
    }
    let Some(options) = parse_options(
        arg0,
        args,
        #[cfg(unix)]
        standalone,
    ) else {
        return 0;
    };
    dispatch(options)
}

fn dispatch(options: Options) -> i32 {
    #[cfg(unix)]
    let inherited_tun_fds = match claim_inherited_tun_fds(&options) {
        Ok(fds) => fds,
        Err(error) => {
            eprintln!("Failed to take inherited TUN descriptors: {error}");
            return 1;
        }
    };
    #[cfg(not(unix))]
    let inherited_tun_fds = process::InheritedTunFds::default();
    let Ok(_file_logs) = initialize_logging(&options.log_files) else {
        return 1;
    };
    if !options.explicit_config
        && let Some(status) = special_command(&options)
    {
        return status;
    }
    run_process(options, inherited_tun_fds)
}
fn special_command(options: &Options) -> Option<i32> {
    anti_dpi_probe::command(&options.args, options.dry_run)
        .or_else(|| run_generator(&options.args, &options.arg0))
}

fn run_process(options: Options, inherited_tun_fds: process::InheritedTunFds) -> i32 {
    let mut options = options;
    if options.args.is_empty() {
        println!("No config specified, assuming loading from file config.blazecore.json");
        options.args.push("config.blazecore.json".to_string())
    }
    if options.dry_run {
        println!("Starting dry run.")
    }
    let workers = worker_count(options.num_threads);
    let runtime = runtime(workers);
    let result = runtime.block_on(start(options, workers, inherited_tun_fds));
    let code = match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("blazecore: {error}");
            1
        }
    };
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    code
}
fn worker_count(mut num_threads: usize) -> WorkerCount {
    if num_threads == 0 {
        num_threads = std::cmp::max(
            2,
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
        );
        debug!("Runtime threads: {num_threads}");
    } else {
        println!("Using custom thread count ({num_threads})");
    }
    WorkerCount::new(num_threads)
}
fn runtime(workers: WorkerCount) -> tokio::runtime::Runtime {
    let mut builder = if workers.get() == 1 {
        Builder::new_current_thread()
    } else {
        let mut mt = Builder::new_multi_thread();
        mt.worker_threads(workers.get());
        mt
    };

    builder
        .enable_io()
        .enable_time()
        .build()
        .expect("Could not build tokio runtime")
}
async fn start(
    options: Options,
    workers: WorkerCount,
    inherited_tun_fds: process::InheritedTunFds,
) -> std::io::Result<()> {
    let Options {
        args,
        dry_run,
        no_reload,
        #[cfg(target_os = "linux")]
        explicit_config,
        ..
    } = options;
    #[cfg(target_os = "linux")]
    if !explicit_config && !dry_run && args.len() == 1 && args[0] == "cleanup-tun" {
        return crate::desktop::cleanup().await;
    }
    let browser = crate::xhttp::browser::Dialer::from_environment(dry_run).await?;
    let policy = process::RunPolicy { dry_run, no_reload };
    process::run_with_inherited_tun(args, policy, workers, browser, inherited_tun_fds).await
}
