use super::*;
fn private_options() -> OpenOptions {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options
}

fn validate_private_file(file: &File, _check_owner: bool) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(invalid("ACME state files must be regular files"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0
            || (_check_owner && metadata.uid() != unsafe { libc::geteuid() })
        {
            return Err(invalid(
                "ACME state files must be owner-only and owned by the current user",
            ));
        }
    }
    Ok(())
}

fn open_private(path: &Path, new: bool) -> io::Result<File> {
    let file = private_options()
        .write(true)
        .create(true)
        .create_new(new)
        .open(path)?;
    validate_private_file(&file, true)?;
    Ok(file)
}

pub(in super::super) fn lock_state(config: &AcmeConfig) -> io::Result<File> {
    create_directory(config)?;
    let lock = open_private(&config.state_dir.join("lock"), false)?;
    lock.try_lock().map_err(|_| {
        io::Error::other("ACME state_dir is already owned by another source or process")
    })?;
    Ok(lock)
}
fn create_directory(config: &AcmeConfig) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&config.state_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(&config.state_dir)?;
        if meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
            return Err(invalid(
                "ACME state_dir must be owner-only and owned by the current user",
            ));
        }
    }
    Ok(())
}
pub(super) fn load(config: &AcmeConfig) -> io::Result<Option<State>> {
    load_state(config, true)
}

fn load_state(config: &AcmeConfig, check_owner: bool) -> io::Result<Option<State>> {
    let file = match private_options().open(config.state_dir.join("state.json")) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    validate_private_file(&file, check_owner)?;
    let state = read_state(file)?;
    if state.directory_url != config.directory_url || state.domains != config.domains {
        return Err(invalid(
            "ACME state identity differs; use a distinct state_dir when changing CA or domains",
        ));
    }
    if state.certificate.is_some() != state.private_key.is_some()
        || state.order_url.is_some() != state.order_key.is_some()
    {
        return Err(invalid("incomplete ACME durable state"));
    }
    Ok(Some(state))
}
fn read_state(file: File) -> io::Result<State> {
    let mut text = String::new();
    file.take(super::super::MAX_PEM_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > super::super::MAX_PEM_BYTES {
        return Err(invalid("ACME state exceeds 1 MiB"));
    }
    serde_json::from_str(&text).map_err(|_| invalid("invalid ACME durable state"))
}
pub(in super::super) fn validate_state(config: &AcmeConfig) -> io::Result<()> {
    match load_state(config, false) {
        Ok(_) => Ok(()),
        // A nonprivileged config check may not have the runtime user's state access.
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        Err(error) => Err(state_error(config, error)),
    }
}

pub(in super::super) fn state_error(config: &AcmeConfig, error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("ACME state_dir '{}': {error}", config.state_dir.display()),
    )
}

pub(super) fn persist(config: &AcmeConfig, state: &State) -> io::Result<()> {
    let bytes =
        serde_json::to_vec(state).map_err(|_| io::Error::other("cannot encode ACME state"))?;
    if bytes.len() as u64 > super::super::MAX_PEM_BYTES {
        return Err(invalid("ACME state exceeds 1 MiB"));
    }
    let temporary = config
        .state_dir
        .join(format!(".state-{:016x}", rand::random::<u64>()));
    let result = write_state(config, &temporary, &bytes);
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}
fn write_state(config: &AcmeConfig, temporary: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = open_private(temporary, true)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    std::fs::rename(temporary, config.state_dir.join("state.json"))?;
    #[cfg(test)]
    if tests::FAIL_STATE_SYNC.replace(false) {
        return Err(io::Error::other("fixture state sync failure"));
    }
    #[cfg(unix)]
    File::open(&config.state_dir)?.sync_all()?;
    Ok(())
}
pub(in super::super) fn load_cached(source: &Source, config: &AcmeConfig) -> io::Result<()> {
    if let Some(state) = load(config)?
        && let (Some(cert), Some(key)) = (&state.certificate, &state.private_key)
    {
        match Material::parse(cert, key, &config.domains) {
            Ok(material) => {
                source.publish(material);
            }
            Err(_) => {
                log::error!(
                    "Certificate source {} has no usable cached certificate; normal handshakes will fail until issuance succeeds",
                    source.name
                );
            }
        }
    }
    Ok(())
}

pub(super) fn initial_state(config: &AcmeConfig) -> io::Result<State> {
    let key = rcgen::KeyPair::generate().map_err(io::Error::other)?;
    let state = State {
        directory_url: config.directory_url.clone(),
        domains: config.domains.clone(),
        account_key: key.serialize_pem(),
        credentials: None,
        certificate: None,
        private_key: None,
        order_url: None,
        order_key: None,
        retry_at: 0,
        contacts: Vec::new(),
        ari_retry_at: 0,
        ari_renew_at: 0,
    };
    // Persist the account key before registration, including across a failed response/write.
    persist(config, &state)?;
    Ok(state)
}
