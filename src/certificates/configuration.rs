use super::bindings::{Target, visit};
use super::*;
use crate::config::{BindLocation, ServerConfig};
use std::net::SocketAddr;
fn validate_acme(config: &AcmeConfig) -> io::Result<()> {
    acme::validate_url(&config.directory_url)?;
    if config.state_dir.as_os_str().is_empty()
        || config
            .terms_of_service
            .as_ref()
            .is_some_and(String::is_empty)
    {
        return Err(invalid(
            "ACME requires state_dir; terms_of_service must not be empty when specified",
        ));
    }
    validate_domains(config)?;
    validate_contacts(config)?;
    if let Some(path) = &config.ca_cert {
        acme::client_tls(Some(path))?;
    }
    acme::validate_state(config)?;
    Ok(())
}
fn validate_domains(config: &AcmeConfig) -> io::Result<()> {
    if config.domains.is_empty() || config.domains.len() > 100 {
        return Err(invalid("ACME requires 1 to 100 explicit domains"));
    }
    let mut domains = HashSet::new();
    for domain in &config.domains {
        if domain.len() > 253
            || !domain.contains('.')
            || domain.parse::<std::net::IpAddr>().is_ok()
            || domain.split('.').any(invalid_label)
            || !domains.insert(domain)
        {
            return Err(invalid(
                "ACME domains must be unique lowercase ASCII DNS names; wildcards and IPs are not supported",
            ));
        }
    }
    Ok(())
}
fn invalid_label(label: &str) -> bool {
    label.is_empty()
        || label.len() > 63
        || label.starts_with('-')
        || label.ends_with('-')
        || !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
fn validate_contacts(config: &AcmeConfig) -> io::Result<()> {
    if config
        .contacts
        .iter()
        .any(|contact| !contact.starts_with("mailto:") || contact.contains(['\r', '\n']))
    {
        return Err(invalid("ACME contacts must be mailto: URLs"));
    }
    if let ChallengeConfig::Http01 { listen } = &config.challenge
        && (listen.is_empty() || listen.len() > 16 || listen.iter().any(|addr| addr.port() == 0))
    {
        return Err(invalid(
            "HTTP-01 requires explicit listen addresses with nonzero ports",
        ));
    }
    Ok(())
}
fn collect_named_pems(configs: &[Config]) -> io::Result<HashMap<String, PemSource>> {
    let mut pems = HashMap::new();
    let mut remaining = MAX_NAMED_PEM_BYTES;
    for config in configs {
        let Config::NamedPem(pem) = config else {
            continue;
        };
        if let PemSource::Data(data) = &pem.source {
            remaining = remaining
                .checked_sub(data.len())
                .ok_or_else(|| invalid(NAMED_PEM_LIMIT_MESSAGE))?;
        }
        if pems.insert(pem.pem.clone(), pem.source.clone()).is_some() {
            return Err(invalid(&format!("named pem already exists: {}", pem.pem)));
        }
    }
    Ok(pems)
}
type Sources = HashMap<String, Arc<Source>>;
#[derive(Default)]
struct Declarations {
    names: HashSet<String>,
    http_addresses: Vec<SocketAddr>,
    state_dirs: HashSet<PathBuf>,
}
/// Attach resolvers before legacy PEM expansion erases file identity. Also called by
/// synchronous validation, so inline-only and managed configurations need no async setup.
pub(crate) fn configure(configs: &mut [Config]) -> io::Result<Vec<Arc<Source>>> {
    let mut sources = attached_sources(configs)?;
    let pems = collect_named_pems(configs)?;
    let mut declared = Declarations::default();
    for config in configs.iter() {
        if let Config::CertificateSource(named) = config {
            declared.insert(named, &mut sources)?;
        }
    }
    declared.check_addresses(configs)?;
    let mut resolver = Resolver {
        sources,
        pems,
        expansion: PemExpansionBudget::default(),
    };
    visit(configs, &mut |target| resolver.bind(target))?;
    check_coverage(configs, &resolver.sources)?;
    Ok(resolver.sources.into_values().collect())
}
fn attached_sources(configs: &mut [Config]) -> io::Result<Sources> {
    let mut sources = Sources::new();
    visit(configs, &mut |target| {
        if let Some(source) = target.binding {
            sources.insert(source.name.clone(), source.clone());
        }
        Ok(())
    })?;
    Ok(sources)
}
impl Declarations {
    fn insert(&mut self, named: &NamedSource, sources: &mut Sources) -> io::Result<()> {
        named.validate_file_paths()?;
        let name = &named.certificate_source;
        self.claim(name)?;
        let spec = match &named.source {
            SourceConfig::Files { cert, key } => file_spec(cert, key)?,
            SourceConfig::Acme(acme) => self.acme(name, acme)?,
        };
        if !sources.contains_key(name) {
            sources.insert(name.clone(), Source::new(name.clone(), spec)?);
        }
        Ok(())
    }
    fn claim(&mut self, name: &str) -> io::Result<()> {
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            || !self.names.insert(name.to_owned())
        {
            return Err(invalid(&format!(
                "invalid or duplicate certificate_source name: {name}"
            )));
        }
        Ok(())
    }
    fn acme(&mut self, name: &str, acme: &AcmeConfig) -> io::Result<Spec> {
        validate_acme(acme).map_err(|error| {
            io::Error::new(error.kind(), format!("certificate source {name}: {error}"))
        })?;
        if !self.state_dirs.insert(acme.state_dir.clone()) {
            return Err(invalid("ACME sources must have distinct state_dir paths"));
        }
        if let ChallengeConfig::Http01 { listen } = &acme.challenge {
            self.http_addresses.extend(listen);
        }
        Ok(Spec::Acme(acme.clone()))
    }
    fn check_addresses(&self, configs: &[Config]) -> io::Result<()> {
        let http_addresses = &self.http_addresses;
        for (i, address) in http_addresses.iter().enumerate() {
            if http_addresses[..i]
                .iter()
                .any(|other| addresses_overlap(address, other))
            {
                return Err(invalid("HTTP-01 listen addresses overlap"));
            }
            for config in configs.iter() {
                check_listener(config, *address)?;
            }
        }
        Ok(())
    }
}
fn check_listener(config: &Config, address: SocketAddr) -> io::Result<()> {
    if let Config::Server(server) = config
        && server.transport == Transport::Tcp
        && let crate::config::BindLocation::Address(addresses) = &server.bind_location
    {
        for bound in addresses.iter() {
            if bound.may_overlap_socket(address) {
                return Err(invalid("HTTP-01 address conflicts with a TCP listener"));
            }
        }
    }
    Ok(())
}
fn file_spec(cert: &Path, key: &Path) -> io::Result<Spec> {
    if cert.as_os_str().is_empty() || key.as_os_str().is_empty() {
        return Err(invalid("file source requires cert/key paths"));
    }
    Ok(Spec::Files {
        cert: Input::File(cert.to_owned()),
        key: Input::File(key.to_owned()),
    })
}
struct Resolver {
    sources: Sources,
    pems: HashMap<String, PemSource>,
    expansion: PemExpansionBudget,
}
impl Resolver {
    fn is_file(&self, value: &str) -> bool {
        match self.pems.get(value) {
            Some(source) => matches!(source, PemSource::Path(_)),
            None => crate::config::is_pem_file_path(value),
        }
    }
    fn resolve(&self, value: &str) -> io::Result<Input> {
        Ok(match self.pems.get(value) {
            Some(PemSource::Path(path)) => Input::File(path.into()),
            Some(PemSource::Data(data)) => {
                self.expansion.charge(data.len())?;
                Input::Inline(data.clone())
            }
            None if crate::config::is_pem_file_path(value) => Input::File(value.into()),
            None => Input::Inline(value.into()),
        })
    }
    fn bind(&mut self, target: Target<'_>) -> io::Result<()> {
        let Target {
            binding,
            name,
            cert,
            key,
            sni,
        } = target;
        if let Some(name) = name {
            *binding = Some(self.named(name, cert, key)?);
        } else if binding.is_none() {
            *binding = self.file_binding(cert, key)?;
        }
        check_sni(binding, sni)
    }
    fn named(&self, name: &str, cert: &str, key: &str) -> io::Result<Arc<Source>> {
        if !cert.is_empty() || !key.is_empty() {
            return Err(invalid(
                "certificate_source cannot be combined with cert/key",
            ));
        }
        self.sources
            .get(name)
            .cloned()
            .ok_or_else(|| invalid(&format!("unknown certificate_source reference: {name}")))
    }
    fn file_binding(&mut self, cert: &str, key: &str) -> io::Result<Option<Arc<Source>>> {
        if cert.is_empty() || key.is_empty() {
            return Err(invalid(
                "TLS/QUIC requires both cert and key, or certificate_source",
            ));
        }
        if !self.is_file(cert) && !self.is_file(key) {
            return Ok(None);
        }
        let spec = Spec::Files {
            cert: self.resolve(cert)?,
            key: self.resolve(key)?,
        };
        if let Some(source) = self.sources.values().find(|source| source.spec == spec) {
            return Ok(Some(source.clone()));
        }
        let name = format!("@files-{}", self.sources.len());
        let source = Source::new(name.clone(), spec)?;
        self.sources.insert(name, source.clone());
        Ok(Some(source))
    }
}
fn check_sni(binding: &Option<Arc<Source>>, sni: Option<&str>) -> io::Result<()> {
    if let Some(source) = binding
        && let Spec::Acme(acme) = &source.spec
        && let Some(sni) = sni
        && !acme.domains.iter().any(|domain| domain == sni)
    {
        return Err(invalid(
            "TLS target SNI is not in certificate_source ACME domains",
        ));
    }
    Ok(())
}
fn check_coverage(configs: &[Config], sources: &Sources) -> io::Result<()> {
    let children = std::cell::LazyCell::new(|| challenge_children(configs));
    for source in sources.values() {
        if let Spec::Acme(acme) = &source.spec
            && acme.challenge == ChallengeConfig::TlsAlpn01
            && !acme.domains.iter().all(|domain| {
                configs
                    .iter()
                    .any(|config| covers(config, domain, source, &children))
            })
        {
            return Err(invalid(
                "TLS-ALPN-01 requires an outer TCP TLS target covering every ACME domain",
            ));
        }
    }
    Ok(())
}
type Children<'a> = HashMap<(&'a str, &'a str), &'a ServerProxyConfig>;

fn challenge_children(configs: &[Config]) -> Children<'_> {
    let mut children = HashMap::new();
    for config in configs {
        if let Config::Server(server) = config
            && let BindLocation::Internal { owner } = &server.bind_location
            && let Some(name) = server.name.as_deref()
            && server.transport == Transport::Tcp
        {
            children.insert((owner.as_str(), name), &server.protocol);
        }
    }
    children
}

fn covers(config: &Config, domain: &str, source: &Source, children: &Children<'_>) -> bool {
    let Config::Server(server) = config else {
        return false;
    };
    if server.transport != Transport::Tcp
        || !matches!(server.bind_location, BindLocation::Address(_))
    {
        return false;
    }
    challenge_handler(server, domain, children)
        .is_some_and(|protocol| tls_covers(protocol, domain, source))
}

// At this stage passthrough keys still have their original case. The runtime
// normalizes them before SNI lookup and never falls back after a match.
fn challenge_handler<'a>(
    server: &'a ServerConfig,
    domain: &str,
    children: &Children<'a>,
) -> Option<&'a ServerProxyConfig> {
    let ServerProxyConfig::Tls {
        passthrough_targets,
        ..
    } = &server.protocol
    else {
        return None;
    };
    let Some((_, target)) = passthrough_targets
        .iter()
        .find(|(sni, _)| sni.eq_ignore_ascii_case(domain))
    else {
        return Some(&server.protocol);
    };
    if !target.is_internal() {
        // A socket target is checked separately as a TCP listener.
        return None;
    }
    let key = (server.name.as_deref()?, target.inbound.as_str());
    children.get(&key).copied()
}

fn tls_covers(protocol: &ServerProxyConfig, domain: &str, source: &Source) -> bool {
    let ServerProxyConfig::Tls {
        tls_targets,
        default_tls_target,
        shadowtls_targets,
        reality_targets,
        ..
    } = protocol
    else {
        return false;
    };
    if shadowtls_targets.contains_key(domain) || reality_targets.contains_key(domain) {
        return false;
    }
    tls_targets
        .get(domain)
        .or(default_tls_target.as_deref())
        .and_then(|target| target.certificate_binding.as_ref())
        .is_some_and(|binding| binding.name == source.name)
}
fn addresses_overlap(a: &std::net::SocketAddr, b: &std::net::SocketAddr) -> bool {
    a.port() == b.port() && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
}
