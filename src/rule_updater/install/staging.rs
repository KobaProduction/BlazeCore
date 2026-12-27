use super::*;
pub(super) struct Destination {
    directory: File,
    destination: CString,
    lock: File,
    lock_name: CString,
    original: Option<Metadata>,
    old_digest: Option<blake3::Hash>,
    stage: CString,
}
impl Destination {
    pub(super) fn open(directory: File, name: std::ffi::OsString) -> io::Result<Self> {
        let (lock, lock_name) = lock_destination(&directory, &name)?;
        let destination = c_name(&name)?;
        let (original, old_digest) = inspect(&directory, &destination)?;
        let mut stage_name = name;
        stage_name.push(CACHE_STAGE_SUFFIX);
        let stage = c_name(&stage_name)?;
        clear_stage(&directory, &stage, original.as_ref())?;
        Ok(Self {
            directory,
            destination,
            lock,
            lock_name,
            original,
            old_digest,
            stage,
        })
    }
    pub(super) fn create(self, lease: Option<Arc<CacheLease>>) -> io::Result<Install> {
        let file = open_at(
            &self.directory,
            &self.stage,
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL,
        )?;
        Ok(Install {
            lease,
            directory: self.directory,
            destination: self.destination,
            stage: self.stage,
            file,
            lock: self.lock,
            lock_name: self.lock_name,
            original: self.original,
            old_digest: self.old_digest,
            #[cfg(test)]
            preparation_gate: None,
        })
    }
}
fn lock_destination(directory: &File, name: &OsStr) -> io::Result<(File, CString)> {
    let mut lock_name = name.to_owned();
    lock_name.push(CACHE_LOCK_SUFFIX);
    let lock_name = c_name(&lock_name)?;
    let lock = open_lock_file(directory, &lock_name)?;
    lock.try_lock().map_err(|_| {
        io::Error::new(
            io::ErrorKind::WouldBlock,
            "destination update already owned",
        )
    })?;
    Ok((lock, lock_name))
}
type ExistingCache = (Option<Metadata>, Option<blake3::Hash>);

fn inspect(directory: &File, destination: &CString) -> io::Result<ExistingCache> {
    match open_at(directory, destination, libc::O_RDONLY) {
        Ok(mut old) => {
            let original = old.metadata()?;
            check_file(&original, false)?;
            let digest = if original.len() <= MAX_BYTES {
                Some(hash(&mut old)?)
            } else {
                None
            };
            if stamp(&original) != stamp(&old.metadata()?) {
                return Err(invalid("destination changed while reading"));
            }
            Ok((Some(original), digest))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok((None, None)),
        Err(error) => Err(error),
    }
}
fn clear_stage(directory: &File, stage: &CString, original: Option<&Metadata>) -> io::Result<()> {
    let file = match open_at(directory, stage, libc::O_RDONLY) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    check_file(&metadata, false)?;
    let destination_mode = original.map_or(0o600, MetadataExt::mode);
    let excess_permissions = metadata.mode() & 0o077 & !destination_mode;
    if excess_permissions != 0 {
        return Err(invalid(
            "stale staging permissions exceed destination permissions",
        ));
    }
    // Reserved sidecar, left by an uncatchable termination. Lock is held.
    unlink_at(directory, stage)
}
