use serde::Serialize;
use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use super::{Entry, Range, State, canonical_hostname, invalid};

const RESERVATION_SIZE: u128 = 256;
const MAX_SNAPSHOT_BYTES: usize = 256 * 1024 * 1024;
const SNAPSHOT_ENTRY_BYTES: usize = 700;
const SNAPSHOT_BASE_BYTES: usize = 4096;
pub(super) const MAX_PERSISTENT_ENTRIES: usize =
    (MAX_SNAPSHOT_BYTES - SNAPSHOT_BASE_BYTES) / SNAPSHOT_ENTRY_BYTES;

#[derive(Debug)]
pub(super) struct SnapshotStore {
    path: PathBuf,
    _lock: File,
    pub(super) serial: parking_lot::Mutex<()>,
}

impl Drop for SnapshotStore {
    fn drop(&mut self) {
        // A concurrent fork can retain the open-file description until exec.
        let _ = self._lock.unlock();
    }
}

#[derive(Serialize)]
pub(super) struct Snapshot {
    version: u32,
    owner: String,
    ipv4_range: Option<String>,
    ipv6_range: Option<String>,
    max_entries: usize,
    cursor_v4: Option<IpAddr>,
    cursor_v6: Option<IpAddr>,
    entries: Vec<(String, Entry)>,
}

#[path = "snapshot_reader.rs"]
mod reader;
use reader::read_snapshot;

fn cursor(range: &Option<Range>) -> Option<IpAddr> {
    range.clone().map(|mut range| range.take())
}

impl Snapshot {
    pub(super) fn from_state(state: &State) -> Self {
        let mut snapshot = Self::capture(state);
        for (range, count) in [
            (&state.v4, state.v4_reserved),
            (&state.v6, state.v6_reserved),
        ] {
            if let Some(range) = range {
                snapshot.reserve(range.clone(), count);
            }
        }
        snapshot
    }
    fn capture(state: &State) -> Self {
        Self {
            version: 2,
            owner: state.owner.clone(),
            ipv4_range: state.v4.as_ref().map(|range| range.network.to_string()),
            ipv6_range: state.v6.as_ref().map(|range| range.network.to_string()),
            max_entries: state.forward.cap().get(),
            cursor_v4: cursor(&state.v4),
            cursor_v6: cursor(&state.v6),
            entries: state
                .forward
                .iter()
                .rev()
                .map(|(name, entry)| (name.clone(), entry.clone()))
                .collect(),
        }
    }

    fn reserve(&mut self, mut range: Range, count: usize) {
        let reserved: HashSet<IpAddr> = (0..count).map(|_| range.take()).collect();
        if range.network.is_ipv6() {
            self.cursor_v6 = cursor(&Some(range));
        } else {
            self.cursor_v4 = cursor(&Some(range));
        }
        // Persisted old owners must disappear before their addresses can be reused.
        for (_, entry) in &mut self.entries {
            if entry.v4.is_some_and(|ip| reserved.contains(&ip)) {
                entry.v4 = None;
            }
            if entry.v6.is_some_and(|ip| reserved.contains(&ip)) {
                entry.v6 = None;
            }
        }
        self.entries
            .retain(|(_, entry)| entry.v4.is_some() || entry.v6.is_some());
    }

    fn restore(self, state: &mut State) -> io::Result<()> {
        self.validate(state)?;
        self.restore_cursors(state)?;
        for (name, entry) in self.entries {
            Self::restore_entry(state, name, entry)?;
        }
        Ok(())
    }
    fn validate(&self, state: &State) -> io::Result<()> {
        let expected = Self::from_state(state);
        if self.version != 2
            || self.owner != expected.owner
            || self.ipv4_range != expected.ipv4_range
            || self.ipv6_range != expected.ipv6_range
            || self.max_entries != expected.max_entries
            || self.entries.len() > self.max_entries
        {
            return Err(invalid(
                "incompatible fake DNS snapshot; explicit state migration/reset required",
            ));
        }
        Ok(())
    }
    fn restore_cursors(&self, state: &mut State) -> io::Result<()> {
        for (range, next) in [
            (&mut state.v4, self.cursor_v4),
            (&mut state.v6, self.cursor_v6),
        ] {
            match (range, next) {
                (Some(range), Some(ip)) if allocatable(range, ip) => range.cursor = numeric(ip),
                (None, None) => (),
                _ => return Err(invalid("invalid fake DNS snapshot cursor")),
            }
        }
        Ok(())
    }
    fn restore_entry(state: &mut State, name: String, entry: Entry) -> io::Result<()> {
        if canonical_hostname(&name).as_deref() != Some(&name)
            || state.forward.contains(&name)
            || (entry.v4.is_none() && entry.v6.is_none())
        {
            return Err(invalid("invalid fake DNS snapshot domain"));
        }
        Self::restore_addresses(state, &name, &entry)?;
        state.forward.put(name, entry);
        Ok(())
    }
    fn restore_addresses(state: &mut State, name: &str, entry: &Entry) -> io::Result<()> {
        for (ip, range) in [(entry.v4, &state.v4), (entry.v6, &state.v6)] {
            if let Some(ip) = ip
                && (!range.as_ref().is_some_and(|range| allocatable(range, ip))
                    || state.reverse.insert(ip, name.to_owned()).is_some())
            {
                return Err(invalid("invalid or duplicated fake DNS snapshot address"));
            }
        }
        Ok(())
    }
}

fn numeric(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(ip) => u32::from(ip) as u128,
        IpAddr::V6(ip) => u128::from(ip),
    }
}

fn allocatable(range: &Range, ip: IpAddr) -> bool {
    range.network.contains(ip) && numeric(ip) >= range.first && numeric(ip) <= range.last
}

fn state_path(path: &Path) -> io::Result<PathBuf> {
    // Resolve the parent only: atomic replacement and locking use this filename,
    // not the target of a snapshot-file symlink.
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .canonicalize()?;
    let filename = path
        .file_name()
        .ok_or_else(|| invalid("invalid fake DNS state path"))?;
    Ok(parent.join(filename))
}

fn state_read_options() -> OpenOptions {
    let mut options = File::options();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Check the opened file type without waiting for a FIFO writer.
        options.mode(0o600).custom_flags(libc::O_NONBLOCK);
    }
    options
}

impl SnapshotStore {
    pub(super) fn matches_path(&self, path: &Path) -> io::Result<bool> {
        Ok(self.path == state_path(path)?)
    }

    pub(super) fn open(path: &Path, state: &mut State) -> io::Result<Self> {
        let limit = Self::size_limit(state)?;
        let path = state_path(path)?;
        let lock = Self::acquire(&path)?;
        let store = Self {
            path,
            _lock: lock,
            serial: parking_lot::Mutex::new(()),
        };
        store.restore(state, limit)?;
        Ok(store)
    }
    fn size_limit(state: &State) -> io::Result<u64> {
        let limit = state
            .forward
            .cap()
            .get()
            .saturating_mul(SNAPSHOT_ENTRY_BYTES)
            .saturating_add(SNAPSHOT_BASE_BYTES)
            .saturating_add(
                serde_json::to_vec(&state.owner)
                    .map_err(invalid_json)?
                    .len(),
            );
        if limit > MAX_SNAPSHOT_BYTES {
            return Err(invalid(
                "fake DNS snapshot owner and capacity exceed size bound",
            ));
        }
        Ok(limit as u64)
    }
    fn acquire(path: &Path) -> io::Result<File> {
        let lock_path = path.with_file_name(format!(
            "{}.lock",
            path.file_name().unwrap().to_string_lossy()
        ));
        let lock = state_read_options()
            .write(true)
            .create(true)
            .open(lock_path)?;
        if !lock.metadata()?.is_file() {
            return Err(invalid("fake DNS state lock must be a regular file"));
        }
        lock.try_lock().map_err(|error| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("fake DNS state already owned: {error}"),
            )
        })?;
        Ok(lock)
    }

    fn restore(&self, state: &mut State, limit: u64) -> io::Result<()> {
        let file = match state_read_options().open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        Self::check_file(&file, limit)?;
        let snapshot = read_snapshot(
            BufReader::new(file.take(limit + 1)),
            state.forward.cap().get(),
        )?;
        snapshot.restore(state)?;
        state.checkpoint_revision = Some(state.revision);
        Ok(())
    }
    fn check_file(file: &File, limit: u64) -> io::Result<()> {
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(invalid("fake DNS snapshot must be a regular file"));
        }
        if metadata.len() > limit {
            return Err(invalid("fake DNS snapshot exceeds configured bound"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                return Err(invalid(
                    "fake DNS snapshot must have private permissions (0600)",
                ));
            }
        }
        Ok(())
    }
    pub(super) fn reservation(&self, state: &State, ipv6: bool) -> io::Result<(Snapshot, usize)> {
        let range = if ipv6 {
            state.v6.clone()
        } else {
            state.v4.clone()
        }
        .ok_or_else(|| invalid("fake IP family disabled"))?;
        let capacity = range.last - range.first + 1;
        let count = RESERVATION_SIZE.min(capacity / 2) as usize;
        let mut snapshot = Snapshot::from_state(state);
        snapshot.reserve(range, count);
        Ok((snapshot, count))
    }

    pub(super) fn write(&self, snapshot: &Snapshot) -> io::Result<()> {
        let (path, mut file) = self.temporary()?;
        let result = self.commit(&path, &mut file, snapshot);
        if result.is_err() {
            let _ = std::fs::remove_file(path);
        }
        result
    }
    fn temporary(&self) -> io::Result<(PathBuf, File)> {
        let path = self.path.with_file_name(format!(
            ".{}.{}",
            self.path.file_name().unwrap().to_string_lossy(),
            rand::random::<u64>()
        ));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path)?;
        Ok((path, file))
    }
    fn commit(&self, path: &Path, file: &mut File, snapshot: &Snapshot) -> io::Result<()> {
        let mut writer = BufWriter::new(&mut *file);
        serde_json::to_writer(&mut writer, snapshot).map_err(invalid_json)?;
        writer.flush()?;
        drop(writer);
        file.sync_all()?;
        std::fs::rename(path, &self.path)?;
        #[cfg(unix)]
        File::open(self.path.parent().unwrap())?.sync_all()?;
        Ok(())
    }
}

fn invalid_json(error: serde_json::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error)
}

#[cfg(test)]
#[path = "persistence_tests.rs"]
mod tests;
