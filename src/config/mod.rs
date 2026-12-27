//! Configuration module for the proxy server.
//!
//! This module provides:
//! - [`types`]: All configuration types (server, client, rules, etc.)
//! - [`pem`]: PEM file handling and certificate loading
//! - [`validate`]: Configuration validation and server config creation
//! - [`singbox`]: Sing-box JSON configuration conversion
//! - [`convert_util`]: Utilities for preprocessing JSON-like configs
//!
//! The main entry points are:
//! - [`load_configs`]: Load config files from disk
//! - [`convert_cert_paths`]: Convert PEM file paths to inline data
//! - [`create_server_configs`]: Validate and create final server configs
//! - [`singbox::convert_singbox_config`]: Convert sing-box configs to blazecore format

mod anti_dpi;
pub(crate) mod client_visit;
mod compiler;
pub(crate) mod composition;
#[cfg(test)]
mod composition_tests;
mod fake_dns;
pub(crate) mod input;
mod json_document;
pub(crate) mod linux_wireguard;
mod presets;
pub(crate) mod runtime_change;
pub(crate) mod runtime_edit;
pub use linux_wireguard::{
    LinuxWireguardConfig, LinuxWireguardInitialState, LinuxWireguardPacketBridge,
};
pub(crate) mod windows_wireguard;
pub use windows_wireguard::{
    WindowsWireguardConfig, WindowsWireguardForwardRule, WindowsWireguardInterfaceConfig,
    WindowsWireguardPacketBridge, WindowsWireguardPeer, WindowsWireguardRole,
};
mod lower;
mod outbound_selection;
mod pem;
mod plan_ops;
mod profiled_direct;
pub(crate) mod raw_tun;
pub mod resolved;
pub(crate) mod resolved_visit;
pub(crate) mod rule_visit;
mod target_visit;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
mod tests;
mod types;
mod validate;
#[cfg(any(
    target_os = "android",
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
pub(crate) use validate::{CompileOptions, compile_session};
#[cfg(any(unix, windows))]
mod wireguard_devices;

pub(crate) use anti_dpi::UDP_REPEAT_HOP_LIMIT_AVAILABLE;
pub use anti_dpi::{AntiDpiProfileConfig, AntiDpiProfileRef};
#[cfg(unix)]
pub(crate) use fake_dns::source_tun_endpoint_ips;
pub(crate) use fake_dns::{protects_tun_endpoints, tun_endpoint_ips, validate_tun_endpoints};
#[cfg(any(
    target_os = "android",
    target_os = "ios",
    all(target_os = "macos", feature = "ffi"),
    all(test, unix, feature = "ffi")
))]
pub(crate) use input::MAX_CONFIG_FILE_BYTES;
pub(crate) use input::read_pem_bytes;
pub use outbound_selection::AutoProfileConfig;
pub(crate) use pem::PemExpansionBudget;
pub use pem::convert_cert_paths;
pub(crate) use pem::{is_pem_file_path, pem_candidate_dependencies, pem_reload_dependencies};
pub(crate) use profiled_direct::{
    DIRECT_IP_OPTIONS_AVAILABLE, DIRECT_TCP_OPTIONS_AVAILABLE, MAX_SEGMENT_SIZE_MAX_BYTES,
    MAX_SEGMENT_SIZE_MIN_BYTES, RECEIVE_WINDOW_CLAMP_MAX_BYTES, RECEIVE_WINDOW_CLAMP_MIN_BYTES,
};
pub use resolved::*;
pub use types::*;
#[cfg(all(test, unix))]
pub(crate) use validate::validate_rule_bootstrap;
#[cfg(unix)]
pub(crate) use validate::validate_rule_bootstrap_with_browser;
pub use validate::{ValidatedConfigs, create_server_configs};
pub(crate) use validate::{
    validate_resolved_client_vision_protocol, validate_resolved_server_vision,
};

/// Loads and combines strict JSON v1 configuration documents from disk.
///
/// File-backed PEMs are prepared by [`create_server_configs`] or [`compile_configs`].
pub async fn load_configs(args: &[String]) -> std::io::Result<Vec<Config>> {
    let mut configs = load_config_files(args).await?;
    let files: Vec<_> = args.iter().map(std::path::PathBuf::from).collect();
    crate::rule_set::validate_remote_paths(&mut configs, &files)?;
    Ok(configs)
}

pub(crate) async fn load_config_files(args: &[String]) -> std::io::Result<Vec<Config>> {
    load_config_candidate(args, false)
        .await
        .and_then(|candidate| {
            if candidate
                .source
                .as_ref()
                .is_some_and(|source| source.has_tagged_managed_access())
            {
                return Err(invalid_document(
                    "tagged managed access requires the native process".into(),
                ));
            }
            Ok(candidate.configs)
        })
}

pub(crate) struct ConfigCandidate {
    pub configs: Vec<Config>,
    pub source: Option<std::sync::Arc<ConfigSource>>,
}

pub(crate) use json_document::{Source as ConfigSource, ValidatedInboundTag};

impl ConfigCandidate {
    pub(crate) async fn embedded(text: String) -> std::io::Result<std::sync::Arc<ConfigSource>> {
        blocking_compile(move || {
            let mut batch = json_document::Batch::default();
            batch.add(&text, None).map_err(invalid_document)?;
            let source = batch.resolve().map_err(invalid_document)?;
            if source.has_tagged_managed_access() {
                return Err(invalid_document(
                    "tagged managed access requires the native process".into(),
                ));
            }
            Ok(std::sync::Arc::new(source))
        })
        .await
    }

    fn new(source: ConfigSource, retain: bool) -> std::io::Result<Self> {
        let configs = source.compile().map_err(invalid_document)?;
        let source = (source.has_tagged_managed_access()
            || (retain
                && configs.iter().any(
                    |config| matches!(config, Config::ClashApi(config) if config.management_api),
                )))
        .then(|| std::sync::Arc::new(source));
        Ok(Self { configs, source })
    }

    pub(crate) fn managed_access_tags(&self) -> std::io::Result<Option<Vec<ValidatedInboundTag>>> {
        match &self.source {
            Some(source) => source
                .managed_access_tags(&self.configs)
                .map_err(invalid_document),
            None => Ok(None),
        }
    }

    pub(crate) async fn edited(
        source: std::sync::Arc<ConfigSource>,
        changes: Vec<runtime_edit::Edit>,
    ) -> std::io::Result<Self> {
        blocking_compile(move || {
            let mut source = (*source).clone();
            source.edit(changes)?;
            let configs = source.compile().map_err(invalid_document)?;
            Ok(Self {
                configs,
                source: Some(std::sync::Arc::new(source)),
            })
        })
        .await
    }

    pub(crate) async fn from_active_source(
        source: std::sync::Arc<ConfigSource>,
    ) -> std::io::Result<Self> {
        blocking_compile(move || {
            let configs = source.compile().map_err(invalid_document)?;
            Ok(Self {
                configs,
                source: Some(source),
            })
        })
        .await
    }
}

pub(crate) async fn load_config_candidate(
    args: &[String],
    retain: bool,
) -> std::io::Result<ConfigCandidate> {
    let mut batch = json_document::Batch::default();
    let mut remaining = input::MAX_CONFIG_BATCH_BYTES;
    for filename in args {
        check_config_extension(filename)?;
        let bytes = input::read_config(filename, remaining)
            .await
            .map_err(|error| {
                invalid_document(format!("Could not read config file {filename}: {error}"))
            })?;
        remaining -= bytes.len() as u64;
        let filename = filename.clone();
        batch = blocking_compile(move || append_document(batch, &filename, &bytes)).await?;
    }
    blocking_compile(move || {
        ConfigCandidate::new(batch.resolve().map_err(invalid_document)?, retain)
    })
    .await
}

fn check_config_extension(filename: &str) -> std::io::Result<()> {
    let path = std::path::Path::new(filename);
    if path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
    {
        return Err(invalid_document(format!(
            "Unsupported configuration file extension in {filename}. Expected JSON v1"
        )));
    }

    Ok(())
}

fn append_document(
    mut batch: json_document::Batch,
    filename: &str,
    bytes: &[u8],
) -> std::io::Result<json_document::Batch> {
    let path = std::path::Path::new(filename);
    let source = std::str::from_utf8(bytes)
        .map_err(|_| invalid_document(format!("Config file {filename} must be UTF-8")))?;
    batch.add(source, Some(path)).map_err(|error| {
        invalid_document(format!("Could not parse config file {filename}: {error}"))
    })?;
    Ok(batch)
}

fn invalid_document(message: String) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message)
}

/// Prepares file-backed PEMs asynchronously and validates configs on a blocking worker.
pub async fn compile_configs(configs: Vec<Config>) -> std::io::Result<ValidatedConfigs> {
    compile_configs_with_memory(configs, None).await
}

pub(crate) async fn compile_configs_with_memory(
    mut configs: Vec<Config>,
    memory: Option<crate::rule_set::MemorySources>,
) -> std::io::Result<ValidatedConfigs> {
    let pem_dependencies = pem_reload_dependencies(&mut configs)?;
    let (configs, _) = convert_cert_paths(configs).await?;
    let validated = compile_for_runtime(
        configs,
        memory,
        false,
        crate::thread_util::WorkerCount::STANDALONE,
        crate::xhttp::browser::Dialer::Native,
    )
    .await?;
    Ok(with_pem_reload_dependencies(validated, pem_dependencies))
}

fn compile_with_pem_paths(mut configs: Vec<Config>) -> std::io::Result<ValidatedConfigs> {
    let pem_dependencies = pem_reload_dependencies(&mut configs)?;
    let configs = pem::convert_cert_paths_blocking(configs)?;
    let validated = validate::create_server_configs_with_memory(
        configs,
        None,
        false,
        crate::thread_util::WorkerCount::STANDALONE,
        &crate::xhttp::browser::Dialer::Native,
    )?;
    Ok(with_pem_reload_dependencies(validated, pem_dependencies))
}

fn with_pem_reload_dependencies(
    mut validated: ValidatedConfigs,
    pem_dependencies: Vec<std::path::PathBuf>,
) -> ValidatedConfigs {
    if !pem_dependencies.is_empty() {
        validated.reload_files.extend(pem_dependencies);
        validated.reload_files.sort_unstable();
        validated.reload_files.dedup();
    }
    validated
}

// Runtime callers prepare PEMs before rule bootstrapping or FFI validation.
pub(crate) async fn compile_for_runtime(
    configs: Vec<Config>,
    memory: Option<crate::rule_set::MemorySources>,
    attached_tun: bool,
    workers: crate::thread_util::WorkerCount,
    browser: crate::xhttp::browser::Dialer,
) -> std::io::Result<ValidatedConfigs> {
    blocking_compile(move || {
        validate::create_server_configs_with_memory(
            configs,
            memory,
            attached_tun,
            workers,
            &browser,
        )
    })
    .await
}

#[cfg(all(test, unix, feature = "ffi"))]
pub(crate) async fn compile_configs_with_attached_tun(
    configs: Vec<Config>,
) -> std::io::Result<ValidatedConfigs> {
    compile_for_runtime(
        configs,
        None,
        true,
        crate::thread_util::WorkerCount::STANDALONE,
        crate::xhttp::browser::Dialer::Native,
    )
    .await
}

pub(crate) async fn blocking_compile<T: Send + 'static>(
    compile: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    static COMPILER: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
    let permit = COMPILER.acquire().await.map_err(std::io::Error::other)?;
    tokio::task::spawn_blocking(move || {
        // A canceled caller cannot release the permit while its build is still running.
        let _permit = permit;
        compile()
    })
    .await
    .map_err(std::io::Error::other)?
}

/// Load config from a string (used by FFI targets).
#[cfg(any(test, target_os = "android", target_os = "ios", feature = "ffi"))]
#[cfg_attr(
    all(feature = "ffi", not(any(target_os = "android", target_os = "ios"))),
    allow(dead_code)
)]
pub fn load_config_str(config_str: &str) -> std::io::Result<Vec<Config>> {
    if config_str.len() as u64 > input::MAX_CONFIG_FILE_BYTES {
        return Err(invalid_document(
            "configuration string exceeds 8 MiB".to_owned(),
        ));
    }
    let mut batch = json_document::Batch::default();
    batch.add(config_str, None).map_err(invalid_document)?;
    batch.compile().map_err(invalid_document)
}
