use super::*;
enum Identity {
    Canonical(PathBuf),
    Link(PathBuf),
}
pub(crate) fn source_identity(path: &Path) -> io::Result<PathBuf> {
    let mut absolute = std::path::absolute(path)?;
    let mut followed = HashSet::new();
    for _ in 0..40 {
        if !followed.insert(absolute.clone()) {
            break;
        }
        match resolve(&absolute, path)? {
            Identity::Canonical(result) => return Ok(result),
            Identity::Link(target) => absolute = target,
        }
    }
    Err(invalid(
        "rule source symlink chain exceeds 40 links or contains a loop",
    ))
}
fn resolve(absolute: &Path, path: &Path) -> io::Result<Identity> {
    let mut ancestor = absolute;
    let mut suffix = Vec::new();
    loop {
        if let Ok(mut canonical) = ancestor.canonicalize() {
            canonical.extend(suffix.iter().rev());
            return Ok(Identity::Canonical(canonical));
        }
        // Resolve aliases before reattaching missing descendants. Otherwise a
        // not-yet-created state directory could bypass the managed namespace.
        if let Ok(target) = std::fs::read_link(ancestor) {
            let mut target = ancestor.parent().unwrap().join(target);
            target.extend(suffix.iter().rev());
            return Ok(Identity::Link(target));
        }
        let (Some(parent), Some(name)) = (ancestor.parent(), ancestor.file_name()) else {
            return Err(unresolved(path));
        };
        suffix.push(name.to_os_string());
        ancestor = parent;
    }
}
fn unresolved(path: &Path) -> io::Error {
    invalid(format!(
        "rule resource path {} has an unresolved parent or inaccessible root",
        path.display()
    ))
}
pub(crate) fn validate_remote_paths(configs: &mut [Config], extra: &[PathBuf]) -> io::Result<()> {
    let remotes = remote_sources(configs)?;
    let Some(directory) = cache_directory(configs)? else {
        return Ok(());
    };
    let cache = CacheDirectory::new(directory)?;
    for source in &remotes {
        cache.check_remote(source)?;
    }
    visit_sources(configs, &mut |source| cache.check_local(source))?;
    Reserved::collect(configs, extra)?.validate(&cache)
}
struct CacheDirectory {
    directory: PathBuf,
    identity: PathBuf,
}
impl CacheDirectory {
    fn new(directory: PathBuf) -> io::Result<Self> {
        if !cfg!(unix) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "rule_cache_dir requires Unix",
            ));
        }
        let directory_identity = source_identity(&directory)?;
        #[cfg(target_os = "linux")]
        if directory_identity
            == source_identity(Path::new(crate::desktop::MANAGED_STATE_DIRECTORY))?
        {
            return Err(invalid(
                "rule_cache_dir overlaps the managed TUN state directory",
            ));
        }
        Ok(Self {
            directory,
            identity: directory_identity,
        })
    }
    fn overlaps(&self, path: &Path) -> io::Result<bool> {
        Ok(std::path::absolute(path)?.starts_with(&self.directory)
            || source_identity(path)?.starts_with(&self.identity))
    }
    fn check_remote(&self, source: &RuleSource) -> io::Result<()> {
        if std::path::absolute(&source.path)?.parent() != Some(self.directory.as_path()) {
            return Err(invalid(
                "remote caches must be direct children of rule_cache_dir",
            ));
        }
        if source
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(reserved_name)
        {
            return Err(invalid(
                "rule_cache_dir owner.lock and updater sidecar suffixes are reserved",
            ));
        }
        Ok(())
    }
    fn check_local(&self, source: &RuleSource) -> io::Result<()> {
        if source.url.is_none() && self.overlaps(&source.path)? {
            return Err(invalid(
                "local rule source overlaps rule_cache_dir; managed caches cannot have local aliases",
            ));
        }
        Ok(())
    }
}
fn reserved_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name == CACHE_OWNER_LOCK
        || name.ends_with(CACHE_LOCK_SUFFIX)
        || name.ends_with(CACHE_STAGE_SUFFIX)
}
struct Reserved {
    files: Vec<PathBuf>,
    state_dirs: Vec<PathBuf>,
}
impl Reserved {
    fn collect(configs: &mut [Config], extra: &[PathBuf]) -> io::Result<Self> {
        let mut reserved = extra.to_vec();
        reserved.extend(crate::config::pem_candidate_dependencies(configs)?);
        let mut state = Self {
            files: reserved,
            state_dirs: Vec::new(),
        };
        for config in configs {
            state.reserve(config)?;
        }
        Ok(state)
    }
    fn file(&mut self, path: &Path) -> io::Result<()> {
        if path.file_name().is_none() {
            return Err(invalid(
                "reserved socket, PEM, or state path must name a file",
            ));
        }
        self.files.push(path.into());
        self.files.push(crate::control::store::lock_path(path));
        Ok(())
    }
    fn reserve(&mut self, config: &Config) -> io::Result<()> {
        self.reserve_files(config)?;
        let dns = match config {
            Config::GlobalSettings(settings) => settings
                .default_dns
                .as_ref()
                .and_then(|dns| dns.fake_ip.as_ref()),
            Config::Server(server) => server.dns.as_ref().and_then(|dns| dns.fake_ip.as_ref()),
            Config::TunServer(tun) => tun.dns.as_ref().and_then(|dns| dns.fake_ip.as_ref()),
            Config::DnsConfigGroup(group) => group.fake_ip.as_ref(),
            _ => None,
        };
        if let Some(path) = dns
            .and_then(|policy| policy.options())
            .and_then(|options| options.state_file)
        {
            self.file(&path)?;
        }
        Ok(())
    }
    fn reserve_files(&mut self, config: &Config) -> io::Result<()> {
        match config {
            Config::Server(server) => self.socket(&server.bind_location),
            Config::CacheFile(config) => self.file(&config.cache_file_path),
            Config::ClashApi(config) if !cfg!(windows) => self.socket(&config.bind),
            Config::CertificateSource(source) => self.certificate(&source.source),
            _ => Ok(()),
        }
    }
    fn socket(&mut self, bind: &crate::config::BindLocation) -> io::Result<()> {
        if let crate::config::BindLocation::Path(path) = bind {
            self.file(path)?;
        }
        Ok(())
    }
    fn certificate(&mut self, source: &crate::certificates::SourceConfig) -> io::Result<()> {
        match source {
            crate::certificates::SourceConfig::Files { cert, key } => {
                self.file(cert)?;
                self.file(key)?;
            }
            crate::certificates::SourceConfig::Acme(acme) => {
                self.state_dirs.push(source_identity(&acme.state_dir)?);
                if let Some(path) = &acme.ca_cert {
                    self.file(path)?;
                }
            }
        }
        Ok(())
    }
    fn validate(self, cache: &CacheDirectory) -> io::Result<()> {
        let directory_identity = &cache.identity;
        for path in self.files {
            if cache.overlaps(&path)? {
                return Err(invalid(
                    "rule_cache_dir overlaps a configuration, PEM, socket, or state path",
                ));
            }
        }
        if self
            .state_dirs
            .iter()
            .any(|dir| dir.starts_with(directory_identity) || directory_identity.starts_with(dir))
        {
            return Err(invalid("remote cache overlaps an ACME state directory"));
        }
        Ok(())
    }
}
pub(crate) fn cache_directory(configs: &[Config]) -> io::Result<Option<PathBuf>> {
    let mut settings = None;
    for config in configs {
        if let Config::GlobalSettings(value) = config
            && settings.replace(value).is_some()
        {
            return Err(invalid(
                "global_settings may only be specified once across all config files",
            ));
        }
    }
    let Some(path) = settings.and_then(|settings| settings.rule_cache_dir.as_ref()) else {
        return Ok(None);
    };
    validate_directory(path)?;
    Ok(Some(std::path::absolute(path)?))
}
fn validate_directory(path: &Path) -> io::Result<()> {
    if !path.is_absolute()
        || path.file_name().is_none()
        || path
            .components()
            .any(|component| component == std::path::Component::ParentDir)
    {
        return Err(invalid(
            "rule_cache_dir must be an absolute directory without parent traversal",
        ));
    }
    Ok(())
}
pub fn anchor(configs: &mut [Config], config_file: &Path) -> io::Result<()> {
    let base = std::path::absolute(config_file)?
        .parent()
        .ok_or_else(|| invalid("config path has no parent"))?
        .to_path_buf();
    for config in configs.iter_mut() {
        if let Config::GlobalSettings(settings) = config
            && let Some(path) = &mut settings.rule_cache_dir
        {
            if path.as_os_str().is_empty() {
                return Err(invalid("rule_cache_dir must not be empty"));
            }
            if path.is_relative() {
                *path = base.join(&*path);
            }
        }
    }
    visit_sources(configs, &mut |source| anchor_source(source, &base))
}

pub(crate) fn anchor_expression(
    expression: &mut crate::rules::Expression,
    base: &Path,
) -> io::Result<()> {
    expression.visit_sources(&mut |source| anchor_source(source, base))
}

fn anchor_source(source: &mut RuleSource, base: &Path) -> io::Result<()> {
    if !source.path.as_os_str().is_empty() && source.path.is_relative() {
        source.path = base.join(&source.path);
    }
    Ok(())
}
