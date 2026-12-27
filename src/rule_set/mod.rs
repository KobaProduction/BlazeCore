mod binary;
#[cfg(test)]
mod config_tests;
mod geodata;
mod json;
mod mihomo;
mod mrs;
mod singbox;
mod srs;
mod yaml;

use std::collections::HashSet;
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use blazecore_application::rule_source::{
    self, InputExpansion, InspectedSource, MemoryLookup, ReadSource,
};
use blazecore_matching::budget::{Charge, CompileBudget};
use serde::{Deserialize, Serialize};

use crate::config::{Config, rule_visit};
use crate::rules::{
    Compiler, CompilerEffects, Expression, Predicate, RuleCompileError, invalid, invalid_error,
};
pub use mihomo::Behavior;

/// Conservative YAML parser scratch reservation, excluding retained entries.
pub const YAML_PARSER_SCRATCH_BYTES: usize = 64 * 1024 * 1024;

const MAX_INPUT: usize = 64 * 1024 * 1024;
pub(crate) const CACHE_OWNER_LOCK: &str = "owner.lock";
pub(crate) const CACHE_LOCK_SUFFIX: &str = ".blazecore-update.lock";
pub(crate) const CACHE_STAGE_SUFFIX: &str = ".blazecore-update.tmp";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    Srs,
    SingboxJson,
    MihomoYaml,
    MihomoText,
    Mrs,
    GeositeDat,
    GeoipDat,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSource<C = crate::config::ClientChain> {
    #[serde(default)]
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download: Option<Box<Download<C>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_interval: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<Format>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub behavior: Option<Behavior>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attributes: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Download<C = crate::config::ClientChain> {
    pub client_chain: C,
    pub bootstrap_url: String,
}

pub(crate) type ResolvedRuleSource = RuleSource<crate::config::ResolvedClientChain>;
#[cfg(unix)]
pub(crate) type ResolvedDownload = Download<crate::config::ResolvedClientChain>;

pub(crate) type MemorySources = std::collections::BTreeMap<PathBuf, Arc<MemorySource>>;

pub(crate) struct MemorySource {
    #[cfg(unix)]
    identity: blake3::Hash,
    format: Format,
    predicate: Arc<Predicate>,
    retained_bytes: usize,
    #[cfg(unix)]
    pub(crate) digest: blake3::Hash,
    #[cfg(unix)]
    pub(crate) updated: std::time::Instant,
}

impl MemorySource {
    #[cfg(unix)]
    pub(crate) fn matches<C>(&self, source: &RuleSource<C>) -> io::Result<bool> {
        Ok(self.identity == source.content_identity()?)
    }

    pub(crate) fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }
}

#[derive(PartialEq, Eq, Hash)]
pub(crate) struct SourceKey {
    path: PathBuf,
    format: Format,
    behavior: Option<Behavior>,
    code: Option<String>,
    attributes: Vec<String>,
}

impl SourceKey {
    fn new<C>(path: PathBuf, format: Format, source: &RuleSource<C>) -> Self {
        let mut attributes: Vec<_> = source
            .attributes
            .iter()
            .map(|attribute| attribute.to_ascii_lowercase())
            .collect();
        attributes.sort_unstable();
        attributes.dedup();
        Self {
            path,
            format,
            behavior: source.behavior,
            code: source.code.as_ref().map(|code| code.to_ascii_lowercase()),
            attributes,
        }
    }
}

impl<C> RuleSource<C> {
    pub(crate) fn map_chain<D>(
        self,
        resolve: impl FnOnce(C) -> io::Result<D>,
    ) -> io::Result<RuleSource<D>> {
        Ok(RuleSource {
            path: self.path,
            url: self.url,
            download: self
                .download
                .map(|download| {
                    Ok::<_, io::Error>(Box::new(Download {
                        client_chain: resolve(download.client_chain)?,
                        bootstrap_url: download.bootstrap_url,
                    }))
                })
                .transpose()?,
            update_interval: self.update_interval,
            format: self.format,
            behavior: self.behavior,
            code: self.code,
            attributes: self.attributes,
        })
    }

    fn content_identity(&self) -> io::Result<blake3::Hash> {
        let identity = serde_json::to_vec(&(
            &self.url,
            self.format,
            self.behavior,
            &self.code,
            &self.attributes,
        ))?;
        Ok(blake3::hash(&identity))
    }

    #[cfg(test)]
    pub(crate) fn format(&self, prefix: &[u8]) -> io::Result<Format> {
        self.format_with_hint(prefix, self.url_format()?)
    }

    fn url_format(&self) -> io::Result<Option<Format>> {
        Ok(self
            .parsed_url()?
            .and_then(|url| extension(Path::new(url.path()))))
    }

    fn format_with_hint(&self, prefix: &[u8], hint: Option<Format>) -> io::Result<Format> {
        if let Some(format) = self.format {
            return Ok(format);
        }
        if prefix.starts_with(b"SRS") {
            return Ok(Format::Srs);
        }
        if prefix.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            // Zstd selects the MRS decoder, which still validates the payload.
            return Ok(Format::Mrs);
        }
        if let Some(format) = hint {
            return Ok(format);
        }
        if let Some(format) = extension(&self.path) {
            return Ok(format);
        }
        Err(invalid(
            "cannot detect rule source format; specify format explicitly (DAT requires geosite_dat or geoip_dat)",
        ))
    }

    pub(crate) fn interval(&self) -> io::Result<std::time::Duration> {
        let value = self.update_interval.as_deref().unwrap_or("24h");
        let (number, unit) = value
            .split_at_checked(value.len().saturating_sub(1))
            .ok_or_else(|| invalid("invalid update_interval"))?;
        let factor = match unit {
            "s" => 1,
            "m" => 60,
            "h" => 3600,
            "d" => 86400,
            _ => 0,
        };
        let secs = number
            .parse::<u64>()
            .ok()
            .and_then(|n| n.checked_mul(factor))
            .filter(|n| (1..=365 * 86400).contains(n))
            .ok_or_else(|| invalid("update_interval requires 1s to 365d, using s, m, h or d"))?;
        Ok(std::time::Duration::from_secs(secs))
    }

    pub(crate) fn parsed_url(&self) -> io::Result<Option<url::Url>> {
        let Some(raw) = &self.url else {
            self.validate_local()?;
            return Ok(None);
        };
        let url = Self::parse_remote(raw)?;
        if self.download.is_none() {
            return Err(invalid(
                "remote rules require explicit download.client_chain and download.bootstrap_url",
            ));
        }
        self.interval()?;
        #[cfg(not(unix))]
        {
            drop(url);
            Err(invalid("remote rule updates require Unix"))
        }
        #[cfg(unix)]
        Ok(Some(url))
    }
    fn validate_local(&self) -> io::Result<()> {
        if self.path.as_os_str().is_empty() {
            return Err(invalid("local rule source requires path"));
        }
        if self.download.is_some() || self.update_interval.is_some() {
            return Err(invalid("download/update_interval requires url"));
        }
        Ok(())
    }
    fn parse_remote(raw: &str) -> io::Result<url::Url> {
        if raw.len() > 8192 {
            return Err(invalid("rule source URL exceeds 8192 bytes"));
        }
        let url = url::Url::parse(raw).map_err(|_| invalid("invalid rule source URL"))?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid(
                "rule source requires HTTP(S) without credentials or fragment",
            ));
        }
        Ok(url)
    }
}

fn extension(path: &Path) -> Option<Format> {
    match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "srs" => Some(Format::Srs),
        "mrs" => Some(Format::Mrs),
        "json" => Some(Format::SingboxJson),
        "yaml" | "yml" => Some(Format::MihomoYaml),
        "txt" => Some(Format::MihomoText),
        _ => None,
    }
}

impl RuleSource {
    pub(crate) fn from_path(path: PathBuf) -> Self {
        Self {
            path,
            url: None,
            download: None,
            update_interval: None,
            format: None,
            behavior: None,
            code: None,
            attributes: Vec::new(),
        }
    }
}

pub(crate) type SourceVisitor<'a> = dyn FnMut(&mut RuleSource) -> io::Result<()> + 'a;

pub(crate) fn visit_sources(
    configs: &mut [Config],
    visitor: &mut SourceVisitor<'_>,
) -> io::Result<()> {
    for config in configs.iter_mut() {
        if let Config::RuleSourceGroup(group) = config {
            for expression in &mut group.rules {
                expression.visit_sources(visitor)?;
            }
        }
    }
    rule_visit::visit(
        configs,
        &mut |rule| rule.criteria.expression.visit_sources(visitor),
        &mut |_| Ok(()),
    )
}

pub fn dependencies(configs: &mut [Config]) -> io::Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    visit_sources(configs, &mut |source| {
        if source.parsed_url()?.is_none() {
            paths.push(source.path.clone());
        }
        Ok(())
    })?;
    paths.sort();
    paths.dedup();
    Ok(paths)
}

mod paths;
mod reader;
mod sources;
pub use paths::anchor;
#[cfg(all(unix, test))]
pub(crate) use paths::source_identity;
pub(crate) use paths::{anchor_expression, cache_directory, validate_remote_paths};
pub(crate) use reader::compile_source;
#[cfg(any(unix, test))]
pub(crate) use reader::load_memory;
pub use reader::load_source;
pub use sources::load;
pub(crate) use sources::{normalize_sources, remote_sources};
#[cfg(test)]
mod tests;
