use super::MAX_BYTES;
use crate::rule_set::{CACHE_LOCK_SUFFIX, CACHE_OWNER_LOCK, CACHE_STAGE_SUFFIX};
use crate::rules::invalid;
use std::ffi::{CString, OsStr};
use std::fs::{File, Metadata};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

mod filesystem;
mod staging;
use filesystem::*;

pub(crate) fn cache_file(path: &Path, lease: Option<&CacheLease>) -> io::Result<File> {
    let (directory, name) = cache_path(path, lease)?;
    let file = open_at(&directory, &c_name(&name)?, libc::O_RDONLY)?;
    check_file(&file.metadata()?, false)?;
    Ok(file)
}

pub(crate) fn create_cache_directory(directory: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("rule_cache_dir {}: {error}", directory.display()),
            )
        })
}

#[derive(Debug)]
pub(crate) struct CacheLease {
    path: PathBuf,
    directory: File,
    lock: File,
}

impl CacheLease {
    pub(crate) fn check(&self) -> io::Result<()> {
        self.check_identity().map_err(|error| {
            invalid(format!(
                "rule_cache_dir {} lease lost; restart required: {error}",
                self.path.display()
            ))
        })
    }

    fn check_identity(&self) -> io::Result<()> {
        let (current, _) = checked_path(&self.path.join(CACHE_OWNER_LOCK))?;
        let owned = self.directory.metadata()?;
        let current = current.metadata()?;
        check_directory(&owned)?;
        if (owned.dev(), owned.ino()) != (current.dev(), current.ino()) {
            return Err(invalid("rule_cache_dir replaced; restart required"));
        }
        self.check_lock()
    }
    fn check_lock(&self) -> io::Result<()> {
        let lock = open_at(
            &self.directory,
            &c_name(OsStr::new(CACHE_OWNER_LOCK))?,
            libc::O_RDONLY,
        )?
        .metadata()?;
        check_file(&lock, true)?;
        let owned = self.lock.metadata()?;
        if (owned.dev(), owned.ino()) != (lock.dev(), lock.ino()) {
            return Err(invalid(
                "rule_cache_dir owner.lock replaced; restart required",
            ));
        }
        Ok(())
    }
}

fn cache_path(path: &Path, lease: Option<&CacheLease>) -> io::Result<(File, std::ffi::OsString)> {
    let Some(lease) = lease else {
        return checked_path(path);
    };
    let path = cache_destination(path)?;
    if path.parent() != Some(lease.path.as_path()) {
        return Err(invalid("remote cache is outside the leased rule_cache_dir"));
    }
    lease.check()?;
    let name = path.file_name().unwrap();
    if name
        .as_bytes()
        .eq_ignore_ascii_case(CACHE_OWNER_LOCK.as_bytes())
    {
        return Err(invalid("rule_cache_dir owner.lock is reserved"));
    }
    Ok((lease.directory.try_clone()?, name.to_owned()))
}

pub(crate) fn cache_lease(directory: &Path) -> io::Result<CacheLease> {
    acquire_lease(directory).map_err(|error: io::Error| {
        io::Error::new(
            error.kind(),
            format!("rule_cache_dir {}: {error}", directory.display()),
        )
    })
}
fn acquire_lease(directory: &Path) -> io::Result<CacheLease> {
    let path = std::path::absolute(directory)?;
    let (directory, name) = checked_path(&directory.join(CACHE_OWNER_LOCK))?;
    let name = c_name(&name)?;
    let file = open_lock_file(&directory, &name)?;
    file.try_lock()
        .map_err(|_| invalid("already owned by another BlazeCore process"))?;
    let lease = CacheLease {
        path,
        directory,
        lock: file,
    };
    lease.check()?;
    Ok(lease)
}

pub(super) struct Install {
    lease: Option<Arc<CacheLease>>,
    directory: File,
    destination: CString,
    stage: CString,
    pub(super) file: File,
    lock: File,
    lock_name: CString,
    original: Option<Metadata>,
    old_digest: Option<blake3::Hash>,
    // Must drop after the lease and lock to preserve the test's completion barrier.
    #[cfg(test)]
    preparation_gate: Option<PreparationGate>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    Unchanged,
    Updated,
    DurabilityUncertain,
}

impl Install {
    pub(super) async fn save(
        path: &Path,
        bytes: Vec<u8>,
        digest: blake3::Hash,
        lease: Option<Arc<CacheLease>>,
    ) -> io::Result<Outcome> {
        let path = path.to_owned();
        let install = blocking(move || {
            let mut install = Self::open_with_lease(&path, lease)?;
            install.file.write_all(&bytes)?;
            Ok(install)
        })
        .await?;
        install.finish_async(digest).await
    }

    #[cfg(test)]
    pub(super) async fn open_async(
        path: &Path,
        lease: Option<Arc<CacheLease>>,
    ) -> io::Result<Self> {
        let path = path.to_owned();
        blocking(move || Self::open_with_lease(&path, lease)).await
    }

    #[cfg(test)]
    pub(super) fn open(path: &Path) -> io::Result<Self> {
        Self::open_with_lease(path, None)
    }

    fn open_with_lease(path: &Path, lease: Option<Arc<CacheLease>>) -> io::Result<Self> {
        let (directory, name) = cache_path(path, lease.as_deref())?;
        let install = staging::Destination::open(directory, name)?.create(lease)?;
        check_file(&install.file.metadata()?, true)?;
        install
            .file
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
        Ok(install)
    }

    pub(super) async fn finish_async(self, digest: blake3::Hash) -> io::Result<Outcome> {
        let (install, unchanged) = blocking(move || {
            let unchanged = self.prepare_finish(digest)?;
            Ok((self, unchanged))
        })
        .await?;
        if unchanged {
            return Ok(Outcome::Unchanged);
        }
        // Only the owning future can publish. A cancelled blocking preparation
        // drops Install without renaming, even if its filesystem work finishes later.
        install.publish()?;
        blocking(move || Ok(install.sync_published())).await
    }

    #[cfg(test)]
    pub(super) fn finish(&mut self, digest: blake3::Hash) -> io::Result<Outcome> {
        if self.prepare_finish(digest)? {
            return Ok(Outcome::Unchanged);
        }
        self.publish()?;
        Ok(self.sync_published())
    }

    fn prepare_finish(&self, digest: blake3::Hash) -> io::Result<bool> {
        if self.unchanged(digest)? {
            return Ok(true);
        }
        self.file.set_permissions(std::fs::Permissions::from_mode(
            self.original.as_ref().map_or(0o600, MetadataExt::mode) & 0o777,
        ))?;
        self.file.sync_all()?;
        self.directory.sync_all()?;
        #[cfg(test)]
        if let Some(gate) = &self.preparation_gate {
            gate.entered.notify_one();
            gate.release
                .lock()
                .unwrap()
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
        }
        Ok(false)
    }

    fn publish(&self) -> io::Result<()> {
        self.check_ownership()?;
        #[cfg(test)]
        self.fail_before_rename()?;
        let fd = self.directory.as_raw_fd();
        if unsafe { libc::renameat(fd, self.stage.as_ptr(), fd, self.destination.as_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn sync_published(&self) -> Outcome {
        let sync = self.directory.sync_all();
        #[cfg(test)]
        let sync = if FAIL_AFTER_RENAME.with(|flag| flag.replace(false)) {
            Err(io::Error::other("injected directory sync failure"))
        } else {
            sync
        };
        if sync.is_err() {
            log::warn!(
                "Validated rule file replaced, but directory sync failed; durability uncertain"
            );
            return Outcome::DurabilityUncertain;
        }
        Outcome::Updated
    }

    fn unchanged(&self, digest: blake3::Hash) -> io::Result<bool> {
        self.check_ownership()?;
        Ok(Some(digest) == self.old_digest)
    }

    fn check_ownership(&self) -> io::Result<()> {
        if let Some(lease) = &self.lease {
            lease.check()?;
        }
        check_directory(&self.directory.metadata()?)?;
        self.check_destination()?;
        for (name, file) in [(&self.lock_name, &self.lock), (&self.stage, &self.file)] {
            let current = open_at(&self.directory, name, libc::O_RDONLY)?.metadata()?;
            check_file(&current, false)?;
            if stamp(&current) != stamp(&file.metadata()?) {
                return Err(invalid("update sidecar replaced during update"));
            }
        }
        Ok(())
    }

    fn check_destination(&self) -> io::Result<()> {
        match open_at(&self.directory, &self.destination, libc::O_RDONLY) {
            Ok(file) => {
                let current = file.metadata()?;
                check_file(&current, false)?;
                if Some(stamp(&current)) != self.original.as_ref().map(stamp) {
                    return Err(invalid(
                        "destination changed during update; not replacing it",
                    ));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound && self.original.is_none() => {}
            Err(error) => return Err(error),
        }
        Ok(())
    }
    #[cfg(test)]
    fn fail_before_rename(&self) -> io::Result<()> {
        if FAIL_RENAME.with(|flag| flag.replace(false)) {
            return Err(io::Error::other("injected rename failure"));
        }
        Ok(())
    }
}

async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> io::Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(io::Error::other)?
}

impl Drop for Install {
    fn drop(&mut self) {
        if let Ok(current) = open_at(&self.directory, &self.stage, libc::O_RDONLY)
            && let (Ok(current), Ok(owned)) = (current.metadata(), self.file.metadata())
            && (current.dev(), current.ino()) == (owned.dev(), owned.ino())
        {
            let _ = unlink_at(&self.directory, &self.stage);
        }
    }
}

#[cfg(test)]
thread_local! { pub(super) static FAIL_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
#[cfg(test)]
thread_local! { pub(super) static FAIL_AFTER_RENAME: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }

#[cfg(test)]
struct PreparationGate {
    entered: std::sync::Arc<tokio::sync::Notify>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    dropped: std::sync::Arc<tokio::sync::Notify>,
}

#[cfg(test)]
impl Drop for PreparationGate {
    fn drop(&mut self) {
        self.dropped.notify_one();
    }
}

#[cfg(test)]
mod tests;
