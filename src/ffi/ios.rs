//! Apple Network Extension FFI bindings for BlazeCore.
//!
//! This module provides C-compatible functions that can be called from Swift
//! via a Network Extension (PacketTunnelProvider).
//!
//! Connect the public packet-flow APIs using the packet-flow C ABI.
//! The descriptor-based start function is available for embedders
//! that already have a packet descriptor.

use std::ffi::{CStr, c_char, c_int, c_long};
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use log::{error, info};
use parking_lot::Mutex;

use crate::config::MAX_CONFIG_FILE_BYTES;
use crate::logging::{DynamicFileLogWriter, LogWriter};

use super::common::{
    self, INITIALIZED, LOG_FILE, LOGGER_INITIALIZED, ServiceStart, TUN_SERVICE, TunnelSource,
    setup_log_file,
};

pub(super) mod packet_flow;
#[cfg(any(target_os = "ios", all(target_os = "macos", feature = "ffi")))]
pub use packet_flow::*;

/// Socket protector callback type.
/// Called from Rust to protect sockets from VPN routing.
/// The callback receives a file descriptor and should return true if protected successfully.
pub type ProtectSocketCallback = Option<extern "C" fn(fd: c_int) -> bool>;

struct AppleSocketProtector(extern "C" fn(fd: c_int) -> bool);

impl crate::tun::SocketProtector for AppleSocketProtector {
    fn protect(&self, fd: std::os::unix::io::RawFd) -> std::io::Result<()> {
        if common::with_callback(|| (self.0)(fd as c_int)) {
            Ok(())
        } else {
            Err(std::io::Error::other("Socket protection failed"))
        }
    }
}

/// Initialize the blazecore library.
///
/// # Arguments
/// * `log_level` - Log level string: "error", "warn", "info", "debug", "trace"
///
/// # Returns
/// * 0 on success
/// * -1 on error
///
/// # Safety
/// `log_level` must be a valid null-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blazecore_init(log_level: *const c_char) -> c_int {
    let _setup = common::LOGGER_SETUP.lock();
    if INITIALIZED.load(Ordering::SeqCst) {
        return 0;
    }

    let level_str = if log_level.is_null() {
        "info"
    } else {
        unsafe { CStr::from_ptr(log_level) }
            .to_str()
            .unwrap_or("info")
    };

    initialize(level_str)
}

fn initialize(level_str: &str) -> c_int {
    let filter = crate::logging::parse_log_level(level_str).unwrap_or(log::LevelFilter::Info);

    if !install(filter) {
        return -1;
    }

    TUN_SERVICE.get_or_init(|| Mutex::new(None));
    INITIALIZED.store(true, Ordering::SeqCst);

    info!("BlazeCore initialized with log level: {}", level_str);
    0
}

fn install(filter: log::LevelFilter) -> bool {
    if !LOGGER_INITIALIZED.load(Ordering::SeqCst) {
        LOG_FILE.get_or_init(|| parking_lot::Mutex::new(None));

        // File-only logging inside the extension.
        let writers: Vec<Box<dyn LogWriter>> = vec![Box::new(DynamicFileLogWriter::new(&LOG_FILE))];
        let directives = vec![crate::logging::Directive {
            name: None,
            level: filter,
        }];
        if crate::logging::init_multi_logger(writers, directives).is_err() {
            return false;
        }
        LOGGER_INITIALIZED.store(true, Ordering::SeqCst);
    }
    true
}

/// Start the blazecore VPN service.
///
/// # Arguments
/// * `config_json` - Version 1 JSON configuration string (must include device_fd in TUN config)
/// * `protect_callback` - Required callback to protect sockets from VPN routing. NULL returns -1.
///
/// # Returns
/// * Handle (> 0) on success
/// * -1 on error
///
/// # Safety
/// `config_json` must be a valid null-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blazecore_start(
    config_json: *const c_char,
    protect_callback: ProtectSocketCallback,
) -> c_long {
    let Some(protect_callback) = protect_callback else {
        return -1;
    };
    unsafe {
        start_apple(
            config_json,
            AppleSocketProtector(protect_callback),
            TunnelSource::ConfiguredFd,
            None,
        )
    }
}

unsafe fn start_apple(
    config_json: *const c_char,
    protector: AppleSocketProtector,
    source: TunnelSource,
    packet_flow: Option<crate::tun::PacketFlowInput>,
) -> c_long {
    if packet_flow::in_callback() {
        return -1;
    }
    let Some(start) = ServiceStart::acquire() else {
        return -1;
    };
    // SAFETY: Both Apple start entry points require a valid NUL-terminated string.
    let config_str = match unsafe { copy_config_json(config_json) } {
        Ok(config) => config,
        Err(error) => {
            error!("blazecore_start: {error}");
            return -1;
        }
    };

    launch(start, config_str, source, protector, packet_flow)
}

fn launch(
    start: ServiceStart,
    config_str: String,
    source: TunnelSource,
    protector: AppleSocketProtector,
    packet_flow: Option<crate::tun::PacketFlowInput>,
) -> c_long {
    info!(
        "blazecore_start: config length = {} bytes",
        config_str.len()
    );

    let id = start.id();
    if let Err(error) = start.start(config_str, source, Arc::new(protector), packet_flow) {
        error!("blazecore_start: failed to create runtime: {error}");
        return -1;
    }

    id
}

/// # Safety
/// A non-null pointer must point to a valid NUL-terminated C string.
unsafe fn copy_config_json(config: *const c_char) -> io::Result<String> {
    if config.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "config_json is null",
        ));
    }

    let length = (0..=MAX_CONFIG_FILE_BYTES as usize)
        .find(|&offset| {
            // SAFETY: The caller guarantees readable bytes through the first NUL.
            // Earlier iterations found no NUL, so this byte is within the string.
            unsafe { config.add(offset).read() == 0 }
        })
        .ok_or_else(common::config_too_large)?;
    // SAFETY: The preceding scan read these initialized bytes in the same
    // allocation, which the caller keeps valid for the duration of this call.
    let bytes = unsafe { std::slice::from_raw_parts(config.cast::<u8>(), length) };
    decode_config(bytes)
}

fn decode_config(bytes: &[u8]) -> io::Result<String> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid UTF-8 in config_json: {error}"),
            )
        })
}

/// Stop the blazecore VPN service.
///
/// # Arguments
/// Pass the handle returned by start. Packet-flow sessions require their own handle.
#[unsafe(no_mangle)]
pub extern "C" fn blazecore_stop(handle: c_long) {
    if !packet_flow::in_callback() {
        common::stop_service_if(|active| active.id == handle);
    }
}

/// Report an underlying network change for the matching VPN session.
#[unsafe(no_mangle)]
pub extern "C" fn blazecore_notify_network_changed(handle: c_long) -> bool {
    common::notify_network_changed(handle)
}

/// Check if the blazecore service is running.
///
/// # Returns
/// * true if running
/// * false if not running
#[unsafe(no_mangle)]
pub extern "C" fn blazecore_is_running() -> bool {
    common::is_service_running()
}

/// Get the blazecore library version.
///
/// # Returns
/// A static string containing the version. Do not free this pointer.
#[unsafe(no_mangle)]
pub extern "C" fn blazecore_get_version() -> *const c_char {
    if option_env!("BLAZECORE_DISTRIBUTION_VERSION").is_some_and(|value| !value.is_empty()) {
        concat!(env!("BLAZECORE_VERSION"), "\0").as_ptr() as *const c_char
    } else {
        concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
    }
}

/// Set the log file path for file-based logging.
///
/// # Arguments
/// * `path` - Absolute path to a regular log file. Symlinks are followed.
///
/// # Returns
/// * 0 on success
/// * -1 on error
///
/// # Safety
/// `path` must be a valid null-terminated C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blazecore_set_log_file(path: *const c_char) -> c_int {
    if path.is_null() {
        return -1;
    }

    let path_str = match unsafe { CStr::from_ptr(path) }.to_str() {
        Ok(s) => s,
        Err(_) => return -1,
    };

    setup_log_file(path_str)
}

#[cfg(test)]
mod tests;
