use std::collections::{HashMap, HashSet};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::Mutex;
use tokio::sync::mpsc;

type FileStamps = HashMap<PathBuf, Option<FileStamp>>;

#[derive(Clone, Default)]
pub(crate) struct EventFilter {
    stamps: Arc<Mutex<FileStamps>>,
}

impl EventFilter {
    fn seed(&self, files: &HashSet<PathBuf>) {
        let mut stamps = self.stamps.lock();
        for path in files {
            stamps
                .entry(path.clone())
                .or_insert_with(|| FileStamp::read(path));
        }
    }

    fn registered(&self, files: &HashSet<PathBuf>) {
        self.stamps.lock().retain(|path, _| files.contains(path));
    }

    fn notify<'a>(&self, paths: impl Iterator<Item = &'a PathBuf>, tx: &mpsc::Sender<()>) {
        let mut stamps = self.stamps.lock();
        let mut changed = false;
        for path in paths {
            let current = FileStamp::read(path);
            if let Some(previous) = stamps.get_mut(path) {
                changed |= current.is_none() || *previous != current;
                *previous = current;
            } else {
                // Retired callbacks must not recreate pruned entries.
                changed = true;
            }
        }
        if changed {
            let _ = tx.try_send(());
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileStamp {
    device: u64,
    inode: u64,
    mode: u32,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl FileStamp {
    #[cfg(unix)]
    fn read(path: &Path) -> Option<Self> {
        let metadata = std::fs::symlink_metadata(path).ok()?;
        if !metadata.is_file() {
            return None;
        }
        let stamp = Self::from_metadata(&metadata);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?;
        stamp
            .reliable((
                i64::try_from(now.as_secs()).ok()?,
                i64::from(now.subsec_nanos()),
            ))
            .then_some(stamp)
    }

    #[cfg(unix)]
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            mode: metadata.mode(),
            size: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
    #[cfg(not(unix))]
    fn read(_path: &Path) -> Option<Self> {
        None
    }

    #[cfg(any(unix, test))]
    fn reliable(&self, now: (i64, i64)) -> bool {
        // Coarse or future timestamps cannot distinguish a replay from a real rewrite.
        (self.modified.1 % 1_000_000 != 0 || self.changed.1 % 1_000_000 != 0)
            && self.modified <= now
            && self.changed <= now
    }
}

pub(crate) fn watch<P: AsRef<Path>>(
    paths: &[P],
    tx: mpsc::Sender<()>,
) -> io::Result<RecommendedWatcher> {
    watch_excluding(paths, tx, None, None)
}

pub(crate) fn watch_excluding<P: AsRef<Path>>(
    paths: &[P],
    tx: mpsc::Sender<()>,
    excluded: Option<&Path>,
    filter: Option<&EventFilter>,
) -> io::Result<RecommendedWatcher> {
    let mut paths_to_watch = WatchPaths::default();
    for path in paths {
        paths_to_watch.include(std::path::absolute(path)?);
    }
    paths_to_watch.register(tx, excluded, filter)
}
#[derive(Default)]
struct WatchPaths {
    files: HashSet<PathBuf>,
    required_directories: HashSet<PathBuf>,
}
impl WatchPaths {
    fn include(&mut self, path: PathBuf) {
        let Self {
            files,
            required_directories,
        } = self;
        if let Some(parent) = path.parent() {
            required_directories.insert(parent.to_path_buf());
        }
        if let Ok(canonical) = std::fs::canonicalize(&path) {
            if let Some(parent) = canonical.parent() {
                required_directories.insert(parent.to_path_buf());
            }
            files.insert(canonical);
        }
        files.insert(path.clone());
        if let Err(error) = resolve_watch_path(&path, files, &mut 0) {
            log::warn!(
                "Could not resolve watch path {}: {error}; retaining lexical and discovered paths for recovery",
                path.display()
            );
        }
    }

    fn register(
        self,
        tx: mpsc::Sender<()>,
        excluded: Option<&Path>,
        filter: Option<&EventFilter>,
    ) -> io::Result<RecommendedWatcher> {
        let WatchTargets {
            files,
            required_directories,
            directories,
            direct_files,
        } = self.targets(excluded)?;
        let mut watcher = make_watcher(tx, &files, filter)?;
        register_paths(
            |path| watcher.watch(path, RecursiveMode::NonRecursive),
            &directories,
            &required_directories,
            &direct_files,
        )?;
        if let Some(filter) = filter {
            filter.registered(&files);
        }
        Ok(watcher)
    }
    fn targets(self, excluded: Option<&Path>) -> io::Result<WatchTargets> {
        let Self {
            mut files,
            required_directories,
        } = self;
        let included = include_filter(excluded)?;
        files.retain(|path| included(path));
        let (required_directories, directories) = watch_directories(&required_directories, &files);
        let direct_files = direct_files(&files, included);
        files.extend(direct_files.iter().cloned());
        Ok(WatchTargets {
            files: Arc::new(files),
            required_directories,
            directories,
            direct_files,
        })
    }
}
fn watch_directories(
    required_directories: &HashSet<PathBuf>,
    files: &HashSet<PathBuf>,
) -> (HashSet<PathBuf>, HashSet<PathBuf>) {
    let required_directories = required_directories
        .iter()
        .map(|path| watch_directory(path))
        .collect();

    let directories: HashSet<_> = files
        .iter()
        .filter_map(|path| path.parent()?.ancestors().find(|parent| parent.is_dir()))
        .map(watch_directory)
        .collect();
    (required_directories, directories)
}
fn include_filter(excluded: Option<&Path>) -> io::Result<impl Fn(&Path) -> bool> {
    let excluded = excluded.map(std::path::absolute).transpose()?;
    let resolved = excluded
        .as_ref()
        .map(|root| root.canonicalize().unwrap_or_else(|_| root.clone()));
    Ok(move |path: &Path| {
        !excluded.as_ref().is_some_and(|root| path.starts_with(root))
            && !resolved.as_ref().is_some_and(|root| path.starts_with(root))
    })
}
fn direct_files(files: &HashSet<PathBuf>, included: impl Fn(&Path) -> bool) -> HashSet<PathBuf> {
    files
        .iter()
        .filter_map(|path| std::fs::canonicalize(path).ok())
        .filter(|path| included(path))
        .filter(|path| path.is_file())
        .collect()
}
fn make_watcher(
    tx: mpsc::Sender<()>,
    files: &Arc<HashSet<PathBuf>>,
    filter: Option<&EventFilter>,
) -> io::Result<RecommendedWatcher> {
    // Preserve prior observations across rebuilds, including failed registrations:
    // the caller may still read these paths before retrying the watch.
    // Registration and watcher destruction must run without the callback's lock.
    if let Some(filter) = filter {
        filter.seed(files);
    }

    let files = files.clone();
    let filter = filter.cloned();
    notify::recommended_watcher(move |result: notify::Result<notify::Event>| match result {
        Ok(event) => handle_event(event, &files, filter.as_ref(), &tx),
        Err(error) => log::warn!("File watcher failed: {error}"),
    })
    .map_err(io::Error::other)
}
fn handle_event(
    event: notify::Event,
    files: &HashSet<PathBuf>,
    filter: Option<&EventFilter>,
    tx: &mpsc::Sender<()>,
) {
    if !matches!(
        event.kind,
        EventKind::Create(_) | EventKind::Modify(_) | EventKind::Remove(_)
    ) {
        return;
    }
    let mut paths = event
        .paths
        .iter()
        .filter(|path| files.contains(*path))
        .peekable();
    if paths.peek().is_none() {
        return;
    }
    if let Some(filter) = filter {
        filter.notify(paths, tx);
    } else {
        let _ = tx.try_send(());
    }
}

fn register_paths(
    mut register: impl FnMut(&Path) -> notify::Result<()>,
    directories: &HashSet<PathBuf>,
    required_directories: &HashSet<PathBuf>,
    direct_files: &HashSet<PathBuf>,
) -> io::Result<()> {
    for directory in directories {
        if let Err(error) = register(directory) {
            directory_error(directory, error, required_directories.contains(directory))?;
        }
    }
    for file in direct_files {
        if let Err(error) = register(file) {
            file_error(file, error)?;
        }
    }
    Ok(())
}
fn directory_error(directory: &Path, error: notify::Error, required: bool) -> io::Result<()> {
    if is_stream_failure(&error) {
        return Err(io::Error::other(error));
    }
    if required {
        if !matches!(&error.kind, notify::ErrorKind::Io(error) if error.kind() == io::ErrorKind::PermissionDenied)
        {
            return Err(io::Error::other(error));
        }
        log::warn!(
            "Could not watch directory {}: {error}; using file watches, atomic replacements may be missed",
            directory.display()
        );
    } else {
        log::warn!(
            "Could not watch intermediate directory {}: {error}",
            directory.display()
        );
    }
    Ok(())
}
fn file_error(file: &Path, error: notify::Error) -> io::Result<()> {
    if is_stream_failure(&error) {
        return Err(io::Error::other(error));
    }
    let missing = match &error.kind {
        notify::ErrorKind::PathNotFound => true,
        notify::ErrorKind::Io(error) => error.kind() == io::ErrorKind::NotFound,
        _ => false,
    };
    if !missing {
        log::warn!("Could not watch file {}: {error}", file.display());
    }
    Ok(())
}

fn is_stream_failure(error: &notify::Error) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    // FSEvents restarts the entire stream for each path; a failed restart loses all watches.
    match &error.kind {
        notify::ErrorKind::Generic(_) => true,
        notify::ErrorKind::Io(error) => !matches!(
            error.kind(),
            io::ErrorKind::NotFound
                | io::ErrorKind::PermissionDenied
                | io::ErrorKind::NotADirectory
        ),
        _ => false,
    }
}

fn watch_directory(path: &Path) -> PathBuf {
    // inotify keeps one event path per inode; register directory aliases only once.
    #[cfg(unix)]
    if let Ok(canonical) = std::fs::canonicalize(path) {
        return canonical;
    }
    path.to_path_buf()
}

struct WatchTargets {
    files: Arc<HashSet<PathBuf>>,
    required_directories: HashSet<PathBuf>,
    directories: HashSet<PathBuf>,
    direct_files: HashSet<PathBuf>,
}
fn resolve_watch_path(
    path: &Path,
    files: &mut HashSet<PathBuf>,
    symlinks: &mut usize,
) -> io::Result<PathBuf> {
    let mut resolved = PathBuf::new();
    for component in path.components() {
        if component == Component::ParentDir {
            resolved.pop();
            continue;
        }
        resolved.push(component);
        inspect_component(&mut resolved, files, symlinks)?;
    }
    files.insert(resolved.clone());
    Ok(resolved)
}

fn inspect_component(
    resolved: &mut PathBuf,
    files: &mut HashSet<PathBuf>,
    symlinks: &mut usize,
) -> io::Result<()> {
    match std::fs::symlink_metadata(&*resolved) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            *resolved = resolve_link(resolved, files, symlinks)?;
        }
        // Retain missing components so creating a target or its parent triggers another reload.
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            files.insert(resolved.clone());
        }
        Err(error) => return Err(error),
        Ok(_) => {}
    }
    Ok(())
}
fn resolve_link(
    resolved: &Path,
    files: &mut HashSet<PathBuf>,
    symlinks: &mut usize,
) -> io::Result<PathBuf> {
    *symlinks += 1;
    if *symlinks > 40 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "too many file symlinks",
        ));
    }
    let target = resolved
        .parent()
        .unwrap()
        .join(std::fs::read_link(resolved)?);
    if cfg!(target_os = "macos") && resolved.parent() == Some(Path::new("/")) {
        // System-volume links cannot be retargeted; tracking them subscribes
        // FSEvents to the entire filesystem even with NonRecursive watches.
        return resolve_watch_path(&target, &mut HashSet::new(), symlinks);
    }
    files.insert(resolved.to_path_buf());
    resolve_watch_path(&target, files, symlinks)
}
/// Wait for a quiet period after the first filesystem event has been received.
pub(crate) async fn debounce(changes: &mut mpsc::Receiver<()>, delay: Duration) {
    loop {
        tokio::select! {
            biased;
            _event = changes.recv() => {
                if _event.is_none() {
                    return;
                }
            },
            _ = tokio::time::sleep(delay) => return,
        }
    }
}

#[cfg(test)]
mod tests;
