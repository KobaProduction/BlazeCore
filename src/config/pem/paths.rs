use std::collections::{BTreeSet, HashMap};
use std::io;
use std::path::{Path, PathBuf};

use super::{PemUsage, is_pem_file_path, visit_config_pems};
use crate::certificates::SourceConfig;
use crate::config::{BindLocation, Config, PemSource};

/// Discover reload-only PEM dependencies before expansion erases file identity.
pub(crate) fn pem_reload_dependencies(
    configs: &mut [Config],
) -> std::io::Result<Vec<std::path::PathBuf>> {
    pem_dependencies(configs, false)
}

pub(crate) fn pem_candidate_dependencies(
    configs: &mut [Config],
) -> std::io::Result<Vec<std::path::PathBuf>> {
    pem_dependencies(configs, true)
}

fn pem_dependencies(
    configs: &mut [Config],
    include_server_identities: bool,
) -> std::io::Result<Vec<std::path::PathBuf>> {
    let named = named_paths(configs);
    let mut paths = BTreeSet::new();
    if include_server_identities {
        paths.extend(named.values().flatten().cloned());
    }
    for config in configs {
        collect_sources(config, &mut paths, include_server_identities)?;
        visit_config_pems(config, &mut |pem, usage| {
            if include_server_identities || matches!(usage, PemUsage::Reload) {
                paths.extend(dependency(&named, pem));
            }
        })?;
    }
    Ok(paths.into_iter().collect())
}

type NamedPaths = HashMap<String, Option<PathBuf>>;

fn named_paths(configs: &[Config]) -> NamedPaths {
    configs
        .iter()
        .filter_map(|config| {
            let Config::NamedPem(pem) = config else {
                return None;
            };
            let path = match &pem.source {
                PemSource::Path(path) => Some(PathBuf::from(path)),
                PemSource::Data(_) => None,
            };
            Some((pem.pem.clone(), path))
        })
        .collect()
}

fn dependency(named: &NamedPaths, pem: &str) -> Option<PathBuf> {
    match named.get(pem) {
        Some(path) => path.clone(),
        None if is_pem_file_path(pem) => Some(PathBuf::from(pem)),
        None => None,
    }
}

fn collect_sources(
    config: &Config,
    paths: &mut BTreeSet<PathBuf>,
    include_server_identities: bool,
) -> io::Result<()> {
    if let Config::CertificateSource(source) = config {
        source.validate_file_paths()?;
        match &source.source {
            SourceConfig::Files { cert, key } if include_server_identities => {
                paths.extend([cert.clone(), key.clone()]);
            }
            SourceConfig::Acme(acme) => {
                paths.extend(acme.ca_cert.iter().cloned());
            }
            _ => {}
        }
    }
    Ok(())
}

pub(in crate::config) fn anchor(
    config: &mut Config,
    file: &Path,
    names: &BTreeSet<String>,
) -> io::Result<()> {
    let absolute = std::path::absolute(file)?;
    let base = absolute
        .parent()
        .ok_or_else(|| io::Error::other("config path has no parent"))?;
    anchor_config(config, base);
    visit_config_pems(config, &mut |pem, _| {
        if !names.contains(pem) && is_pem_file_path(pem) && Path::new(pem.as_str()).is_relative() {
            *pem = base.join(pem.as_str()).to_string_lossy().into_owned();
        }
    })
}

fn anchor_config(config: &mut Config, base: &Path) {
    match config {
        Config::NamedPem(pem) => {
            if let PemSource::Path(path) = &mut pem.source
                && !path.is_empty()
                && Path::new(&*path).is_relative()
            {
                *path = base.join(&*path).to_string_lossy().into_owned();
            }
        }
        Config::CertificateSource(source) => anchor_source(&mut source.source, base),
        Config::CacheFile(cache) => anchor_path(base, &mut cache.cache_file_path),
        Config::Server(server) => anchor_bind(base, &mut server.bind_location),
        Config::ClashApi(api) => anchor_bind(base, &mut api.bind),
        _ => {}
    }
}

fn anchor_path(base: &Path, path: &mut PathBuf) {
    if !path.as_os_str().is_empty() && path.is_relative() {
        *path = base.join(&*path);
    }
}

fn anchor_bind(base: &Path, bind: &mut BindLocation) {
    if let BindLocation::Path(path) = bind {
        anchor_path(base, path);
    }
}

fn anchor_source(source: &mut SourceConfig, base: &Path) {
    match source {
        SourceConfig::Files { cert, key } => {
            anchor_path(base, cert);
            anchor_path(base, key);
        }
        SourceConfig::Acme(acme) => {
            anchor_path(base, &mut acme.state_dir);
            if let Some(path) = &mut acme.ca_cert {
                anchor_path(base, path);
            }
        }
    }
}
