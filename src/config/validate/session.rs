//! Stages shared by standalone and embedded configuration compilation.
use super::inputs::Inputs;
use super::*;
use crate::config::{ControlConfig, GlobalSettings};
use crate::control::catalog::CatalogDraft;
use crate::rule_set::{MemorySources, RuleSource};
use std::io;
use std::mem::take;
use std::path::PathBuf;
use std::sync::Arc;

pub(crate) struct CompileOptions<'a> {
    pub attached_tun: bool,
    pub workers: WorkerCount,
    pub browser: &'a Dialer,
    pub embedded: bool,
}

struct Sources {
    certificates: Vec<Arc<crate::certificates::Source>>,
    catalog: Option<CatalogDraft>,
    rule_cache_dir: Option<PathBuf>,
    reload_files: Vec<PathBuf>,
    remote_rules: Vec<RuleSource>,
}

pub(crate) fn compile_session(
    mut configs: Vec<Config>,
    memory: Option<MemorySources>,
    options: CompileOptions<'_>,
) -> io::Result<ValidatedConfigs> {
    let mut sources = load(&mut configs, memory, options.embedded)?;
    let mut inputs = Inputs::collect(configs, sources.catalog.as_ref())?;
    let mut settings = inputs.globals.take().unwrap_or_default();
    let mut output = assemble(&mut sources, take(&mut inputs.control), &mut settings);
    prepare_native(&mut output, &mut settings, options.attached_tun)?;
    let mut groups = link(
        &mut inputs,
        &mut output,
        settings,
        sources.remote_rules,
        &options,
    )?;
    attach_devices(&mut output, &mut groups, &mut sources.catalog)?;
    let catalog = sources.catalog;
    finish_catalog(&mut output, &groups, catalog, &inputs.pems, options.browser)?;
    #[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
    reject_unavailable_wireguard_flows(&mut output)?;
    Ok(output)
}

fn link(
    inputs: &mut Inputs,
    output: &mut ValidatedConfigs,
    settings: GlobalSettings,
    remote: Vec<RuleSource>,
    options: &CompileOptions<'_>,
) -> io::Result<compiler::Groups> {
    let groups = compile_clients(inputs, output, options.browser, settings.anti_dpi_profiles)?;
    output.dns_groups = resolve_dns(inputs, settings.default_dns, &groups, output.global_limits)?;
    resolve_inputs(output, inputs, &groups, remote, options)?;
    Ok(groups)
}

fn load(
    configs: &mut [Config],
    memory: Option<MemorySources>,
    embedded: bool,
) -> io::Result<Sources> {
    crate::rule_set::validate_remote_paths(configs, &[])?;
    let rule_cache_dir = crate::rule_set::cache_directory(configs)?;
    let certificates = crate::certificates::configure(configs)?;
    let catalog = CatalogDraft::capture_for(configs, embedded)?;
    let mut compiler = crate::rules::Compiler::default();
    compiler.memory = memory.or_else(|| rule_cache_dir.is_none().then(Default::default));
    let mut reload_files = crate::rule_set::dependencies(configs)?;
    reload_files.extend(crate::config::pem_reload_dependencies(configs)?);
    let remote_rules = crate::rule_set::normalize_sources(configs, &mut compiler)?;
    crate::rule_set::load(configs, &mut compiler)?;
    crate::config::rule_visit::compile(configs, &mut compiler)?;
    Ok(Sources {
        certificates,
        catalog,
        rule_cache_dir,
        reload_files,
        remote_rules,
    })
}

fn assemble(
    sources: &mut Sources,
    control: ControlConfig,
    settings: &mut GlobalSettings,
) -> ValidatedConfigs {
    ValidatedConfigs {
        ntp: settings.ntp.take(),
        catalog: None,
        control,
        certificates: take(&mut sources.certificates),
        reload_files: take(&mut sources.reload_files),
        global_limits: settings.limits,
        packet_plan: None,
        configs: Vec::new(),
        dns_groups: Vec::new(),
        wireguard_endpoints: Vec::new(),
        wireguard_bootstrap_dns: settings.wireguard_bootstrap_dns,
        #[cfg(target_os = "linux")]
        linux_wireguard: None,
        #[cfg(windows)]
        windows_wireguard: None,
        remote_rules: Vec::new(),
        rule_cache_dir: sources.rule_cache_dir.take(),
    }
}

fn prepare_native(
    output: &mut ValidatedConfigs,
    settings: &mut GlobalSettings,
    attached: bool,
) -> io::Result<()> {
    let windows = cfg!(windows) && !attached;
    require_native_process(
        settings.windows_wireguard.as_ref(),
        windows,
        WINDOWS_NATIVE_PROCESS,
    )?;
    #[cfg(windows)]
    {
        output.windows_wireguard = settings
            .windows_wireguard
            .take()
            .map(|config| crate::config::windows_wireguard::compile(config, output.global_limits))
            .transpose()?;
    }
    prepare_linux(output, settings, attached)
}

fn prepare_linux(
    _output: &mut ValidatedConfigs,
    settings: &mut GlobalSettings,
    attached: bool,
) -> io::Result<()> {
    let linux = cfg!(target_os = "linux") && !attached;
    require_native_process(
        settings.linux_wireguard.as_ref(),
        linux,
        LINUX_NATIVE_PROCESS,
    )?;
    #[cfg(target_os = "linux")]
    {
        _output.linux_wireguard = settings
            .linux_wireguard
            .take()
            .map(|config| crate::config::linux_wireguard::compile(config, _output.global_limits))
            .transpose()?;
    }
    Ok(())
}

fn compile_clients(
    inputs: &mut Inputs,
    output: &ValidatedConfigs,
    browser: &Dialer,
    profiles: BTreeMap<String, crate::config::AntiDpiProfileConfig>,
) -> io::Result<compiler::Groups> {
    let limits = output.global_limits;
    let mut groups =
        compiler::compile_groups(take(&mut inputs.clients), &inputs.pems, limits, browser)?;
    groups.profiled_direct = crate::config::profiled_direct::Outbounds::compile(
        take(&mut inputs.direct),
        &profiles,
        &groups,
        &inputs.pems,
        limits,
    )?;
    groups.anti_dpi_profiles = profiles;
    groups.validate_browser_probes(!output.control.listeners.is_empty())?;
    Ok(groups)
}

fn resolve_inputs(
    output: &mut ValidatedConfigs,
    inputs: &mut Inputs,
    groups: &compiler::Groups,
    remote: Vec<RuleSource>,
    options: &CompileOptions<'_>,
) -> io::Result<()> {
    let bindings = Bindings {
        clients: groups,
        pems: &inputs.pems,
        rules: &inputs.rules,
        limits: output.global_limits,
    };
    let names: HashSet<_> = output.dns_groups.iter().map(|g| g.name.as_str()).collect();
    output.remote_rules =
        resolve_rule_downloads(remote, groups, &inputs.pems, &names, output.global_limits)?;
    output.configs = resolve_inbounds(
        output,
        &bindings,
        inputs.servers.drain(..),
        inputs.tunnels.drain(..),
        options,
    )?;
    check_capture(output)?;
    check_work(&output.configs)
}

fn resolve_inbounds(
    output: &ValidatedConfigs,
    bindings: &Bindings<'_>,
    servers: impl Iterator<Item = ServerConfig>,
    tunnels: impl Iterator<Item = TunConfig>,
    options: &CompileOptions<'_>,
) -> io::Result<Vec<ResolvedConfig>> {
    let names: HashSet<_> = output.dns_groups.iter().map(|g| g.name.as_str()).collect();
    let mut result = Vec::new();
    for config in servers {
        let dns = config.dns.clone();
        let server = resolve_server_config(config, bindings, options.workers)?;
        validate_dns_group_ref(&dns, &names, "server config")?;
        result.push(ResolvedConfig::Server(server));
    }
    for config in tunnels {
        let dns = config.dns.clone();
        let device = TunDevice::select(output, &config, options.attached_tun);
        let tunnel = resolve_tun_config(config, bindings, device)?;
        validate_dns_group_ref(&dns, &names, "server config")?;
        result.push(ResolvedConfig::TunServer(tunnel));
    }
    Ok(result)
}

fn check_capture(output: &mut ValidatedConfigs) -> io::Result<()> {
    #[cfg(windows)]
    if let Some(native) = &output.windows_wireguard {
        native.bind_packet_bridge(&mut output.configs)?;
    }
    crate::desktop::validate_config(&output.configs)?;
    #[cfg(windows)]
    validate_windows_wireguard_capture(output.windows_wireguard.is_some(), &output.configs)?;
    if !managed_tun(&output.configs) {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    if output.linux_wireguard.is_some() {
        return Err(crate::config::wireguard::invalid(
            "Linux WireGuard cannot coexist with managed TUN capture",
        ));
    }
    check_bindings(&output.configs, &output.control)
}

fn check_bindings(result: &[ResolvedConfig], control: &ControlConfig) -> io::Result<()> {
    let binds = result
        .iter()
        .filter_map(|config| match config {
            ResolvedConfig::Server(server) => Some(&server.bind_location),
            _ => None,
        })
        .chain(control.listeners.iter().map(|listener| &listener.bind));
    for bind in binds {
        if let BindLocation::Address(addresses) = bind
            && addresses.iter().any(|address| !address.is_literal())
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "managed TUN requires literal listener addresses; native hostname lookup is disabled",
            ));
        }
    }
    Ok(())
}

fn check_work(result: &[ResolvedConfig]) -> io::Result<()> {
    let mut evaluation_work = 0usize;
    for rule in crate::config::resolved_visit::rules(result) {
        let predicate = rule
            .criteria
            .compiled
            .as_ref()
            .ok_or_else(|| crate::rules::invalid("rule is missing its compiled predicate"))?;
        evaluation_work = evaluation_work.saturating_add(predicate.evaluation_work());
        if evaluation_work > crate::rules::MAX_ENTRIES {
            return Err(crate::rules::invalid(
                "expanded rule evaluation budget exceeded",
            ));
        }
    }

    Ok(())
}

fn attach_devices(
    output: &mut ValidatedConfigs,
    groups: &mut compiler::Groups,
    catalog: &mut Option<CatalogDraft>,
) -> io::Result<()> {
    validate_wireguard_dns(output)?;
    #[cfg(any(unix, windows))]
    crate::config::wireguard_devices::collect_devices(output, groups, catalog)?;
    #[cfg(target_os = "linux")]
    if let Some(native) = &output.linux_wireguard {
        native.bind_packet_bridge(&mut output.configs)?;
    }
    output.packet_plan = crate::packet_router::compile(output)?;
    #[cfg(any(target_os = "linux", windows))]
    validate_native_flow_conflicts(output)?;
    crate::config::fake_dns::validate(output, catalog.as_ref().map(|c| c.selection.as_ref()))?;
    refresh_catalog_clients(output, groups, catalog)
}

fn finish_catalog(
    output: &mut ValidatedConfigs,
    groups: &compiler::Groups,
    catalog: Option<CatalogDraft>,
    pems: &NamedPems,
    browser: &Dialer,
) -> io::Result<()> {
    let api_enabled = !output.control.listeners.is_empty();
    let limits = output.global_limits;
    output.catalog = catalog
        .map(|catalog| {
            catalog.finish(|client| {
                let client = compiler::compile_client(client, groups, pems, limits)?;
                if browser.enabled() && api_enabled {
                    crate::config::composition::validate_browser_client(&client, 0)?;
                }
                Ok(client)
            })
        })
        .transpose()?;
    Ok(())
}
