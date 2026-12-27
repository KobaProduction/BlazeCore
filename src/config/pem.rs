//! PEM file handling - loading certificates and converting file paths to inline data.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;

use log::debug;

use super::{ClientConfigGroup, Config, NamedPem, PemSource};

mod paths;
mod visit;

pub(super) use paths::anchor;
pub(crate) use paths::{pem_candidate_dependencies, pem_reload_dependencies};
use visit::{visit_config_pems, visit_group};

/// Converts all PEM file references to inline data.
///
/// This function:
/// - Loads all named PEMs that point to files into data-backed PEMs
/// - Converts inline file paths in cert/key fields to new named PEM items
///
/// Returns the converted configs and the count of PEM files loaded.
/// Requires a Tokio runtime.
pub async fn convert_cert_paths(configs: Vec<Config>) -> std::io::Result<(Vec<Config>, usize)> {
    // Both live certificate configuration and named PEM expansion read disk files.
    tokio::task::spawn_blocking(move || load_pem_files(configs))
        .await
        .map_err(io::Error::other)?
}

pub(super) fn convert_cert_paths_blocking(configs: Vec<Config>) -> io::Result<Vec<Config>> {
    load_pem_files(configs).map(|(configs, _)| configs)
}

fn load_pem_files(configs: Vec<Config>) -> io::Result<(Vec<Config>, usize)> {
    let configs = plan_cert_paths(configs)?;
    read_named_pems(configs, super::input::MAX_NAMED_PEM_BYTES)
}

fn read_named_pems(mut configs: Vec<Config>, limit: usize) -> io::Result<(Vec<Config>, usize)> {
    let mut remaining = limit;
    for pem in named_pems_mut(&mut configs) {
        if let PemSource::Data(data) = &pem.source {
            remaining = remaining
                .checked_sub(data.len())
                .ok_or_else(named_pem_limit_error)?;
        }
    }
    let mut loaded = 0;
    for pem in named_pems_mut(&mut configs) {
        if let PemSource::Path(path) = &pem.source {
            debug!("Reading PEM file: {path}");
            let data = super::input::read_named_pem_file(Path::new(path), remaining)
                .map_err(|error| pem_read_error(path, error))?;
            remaining -= data.len();
            pem.source = PemSource::Data(data);
            loaded += 1;
        }
    }
    Ok((configs, loaded))
}

fn named_pem_limit_error() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        super::input::NAMED_PEM_LIMIT_MESSAGE,
    )
}

fn named_pems_mut(configs: &mut [Config]) -> impl Iterator<Item = &mut NamedPem> {
    configs.iter_mut().filter_map(|config| match config {
        Config::NamedPem(pem) => Some(pem),
        _ => None,
    })
}

fn plan_cert_paths(mut all_configs: Vec<Config>) -> io::Result<Vec<Config>> {
    crate::rule_set::validate_remote_paths(&mut all_configs, &[])?;
    crate::certificates::configure(&mut all_configs)?;
    let mut plan = PemPlan::default();
    for config in all_configs {
        plan.push(config);
    }
    let generated = plan.resolve_references()?;
    Ok(plan.assemble(generated))
}

#[derive(Default)]
struct PemPlan {
    path_names: HashMap<String, String>,
    declarations: Vec<NamedPem>,
    servers: Vec<Config>,
    groups: Vec<ClientConfigGroup>,
    other: Vec<Config>,
}

impl PemPlan {
    fn push(&mut self, config: Config) {
        match config {
            Config::NamedPem(pem) => {
                if let PemSource::Path(path) = &pem.source {
                    self.path_names.insert(path.clone(), pem.pem.clone());
                }
                self.declarations.push(pem);
            }
            Config::Server(_) => self.servers.push(config),
            Config::ClientConfigGroup(group) => self.groups.push(group),
            _ => self.other.push(config),
        }
    }

    fn resolve_references(&mut self) -> io::Result<HashMap<String, String>> {
        let known = self
            .declarations
            .iter()
            .map(|pem| pem.pem.as_str())
            .collect();
        let mut paths = HashMap::new();
        let mut generated = HashSet::new();
        let mut collect = |pem: &mut String, _| {
            process_pem_path(pem, &self.path_names, &known, &mut paths, &mut generated);
        };
        for config in &mut self.servers {
            visit_config_pems(config, &mut collect)?;
        }
        for group in &mut self.groups {
            visit_group(group, &mut collect);
        }
        for config in &mut self.other {
            visit_config_pems(config, &mut collect)?;
        }
        Ok(paths)
    }

    fn assemble(self, generated: HashMap<String, String>) -> Vec<Config> {
        let mut configs: Vec<_> = self
            .declarations
            .into_iter()
            .map(Config::NamedPem)
            .collect();
        configs.extend(generated.into_iter().map(|(path, pem)| {
            Config::NamedPem(NamedPem {
                pem,
                source: PemSource::Path(path),
            })
        }));
        configs.extend(self.other);
        configs.extend(self.groups.into_iter().map(Config::ClientConfigGroup));
        configs.extend(self.servers);
        configs
    }
}

#[derive(Clone, Copy)]
enum PemUsage {
    ServerIdentity,
    Reload,
}

type PemVisitor<'a> = dyn FnMut(&mut String, PemUsage) + 'a;

pub(crate) fn is_pem_file_path(s: &str) -> bool {
    !s.trim_start().starts_with("-----BEGIN")
        && (s.contains('/')
            || s.contains('\\')
            || s.ends_with(".pem")
            || s.ends_with(".crt")
            || s.ends_with(".key"))
}

fn pem_read_error(path: &str, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("Failed to read PEM file '{path}': {error}"),
    )
}

fn process_pem_path(
    pem: &mut String,
    known_pem_paths: &HashMap<String, String>,
    known_pem_names: &HashSet<&str>,
    unknown_pem_paths: &mut HashMap<String, String>,
    generated_names: &mut HashSet<String>,
) {
    if known_pem_names.contains(pem.as_str()) || !is_pem_file_path(pem) {
        return;
    }
    if let Some(name) = known_pem_paths.get(pem) {
        pem.clone_from(name);
        return;
    }
    let name = unknown_pem_paths
        .entry(pem.clone())
        .or_insert_with_key(|path| allocate_pem_name(path, known_pem_names, generated_names));
    pem.clone_from(name);
}

fn allocate_pem_name(
    path: &str,
    known_pem_names: &HashSet<&str>,
    generated_names: &mut HashSet<String>,
) -> String {
    let base = format!("inlined-{path}");
    let mut name = base.clone();
    let mut suffix = 1;
    while known_pem_names.contains(name.as_str()) || !generated_names.insert(name.clone()) {
        name = format!("{base}-{suffix}");
        suffix += 1;
    }
    name
}

fn visit_optional_pem(pem: &mut Option<String>, visitor: &mut PemVisitor<'_>) {
    if let Some(pem) = pem {
        visitor(pem, PemUsage::Reload);
    }
}

pub(super) fn embed_pem_from_map(pem: &mut String, named_pems: &NamedPems) -> io::Result<()> {
    if let Some(pem_data) = named_pems.get(pem) {
        named_pems.charge_expansion(pem_data.len())?;
        pem.clone_from(pem_data);
    } else if is_pem_file_path(pem) {
        return Err(unprepared_pem_path(pem));
    }
    Ok(())
}

pub(super) fn embed_optional_pem_from_map(
    pem: &mut Option<String>,
    named_pems: &NamedPems,
) -> io::Result<()> {
    if let Some(pem) = pem {
        embed_pem_from_map(pem, named_pems)?;
    }
    Ok(())
}

#[derive(Debug)]
pub(crate) struct PemExpansionBudget(Cell<usize>);

impl Default for PemExpansionBudget {
    fn default() -> Self {
        Self(Cell::new(64 * 1024 * 1024))
    }
}

impl PemExpansionBudget {
    pub(crate) fn charge(&self, bytes: usize) -> io::Result<()> {
        let remaining = self.remaining().checked_sub(bytes).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "expanded named PEM data exceeds 64 MiB",
            )
        })?;
        self.0.set(remaining);
        Ok(())
    }

    fn remaining(&self) -> usize {
        self.0.get()
    }
}

#[derive(Default)]
pub(super) struct NamedPems {
    data: HashMap<String, String>,
    expansion: PemExpansionBudget,
}

impl NamedPems {
    #[cfg(test)]
    pub(super) fn with_expansion_limit(bytes: usize) -> Self {
        Self {
            expansion: PemExpansionBudget(Cell::new(bytes)),
            ..Self::default()
        }
    }

    pub(super) fn insert(&mut self, name: String, data: String) -> Option<String> {
        self.data.insert(name, data)
    }

    pub(super) fn get(&self, name: &str) -> Option<&String> {
        self.data.get(name)
    }

    pub(super) fn charge_expansion(&self, bytes: usize) -> io::Result<()> {
        self.expansion.charge(bytes)
    }

    pub(super) fn expansion_remaining(&self) -> usize {
        self.expansion.remaining()
    }
}

pub(super) fn unprepared_pem_path(path: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("PEM file path '{path}' was not prepared"),
    )
}

#[cfg(test)]
mod tests;
