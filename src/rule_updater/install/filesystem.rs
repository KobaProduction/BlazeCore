use super::*;
#[cfg(any(target_os = "linux", target_os = "android"))]
const DIRECTORY_SEARCH: i32 = libc::O_PATH;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const DIRECTORY_SEARCH: i32 = libc::O_RDONLY;
pub(super) fn c_name(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes()).map_err(|_| invalid("path contains NUL"))
}

pub(super) fn open_at(directory: &File, name: &CString, flags: i32) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0o600,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) fn open_lock_file(directory: &File, name: &CString) -> io::Result<File> {
    let file = match open_at(directory, name, libc::O_RDWR | libc::O_CREAT | libc::O_EXCL) {
        Ok(file) => {
            check_file(&file.metadata()?, true)?;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            file
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            open_at(directory, name, libc::O_RDWR)?
        }
        Err(error) => return Err(error),
    };
    check_file(&file.metadata()?, true)?;
    Ok(file)
}

pub(super) fn unlink_at(directory: &File, name: &CString) -> io::Result<()> {
    if unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn check_file(metadata: &Metadata, private: bool) -> io::Result<()> {
    let forbidden_mode = if private { 0o7077 } else { 0o7022 };
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.nlink() != 1
        || metadata.mode() & forbidden_mode != 0
    {
        return Err(invalid(
            "file must be owned, regular, singly linked, not group- or world-writable, and have no special mode bits; sidecars must be private",
        ));
    }
    Ok(())
}

pub(super) fn cache_destination(path: &Path) -> io::Result<PathBuf> {
    if path
        .components()
        .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(invalid("parent traversal is not allowed"));
    }
    let path = std::path::absolute(path)?;
    let name = path
        .file_name()
        .ok_or_else(|| invalid("destination must name a file"))?
        .to_string_lossy()
        .to_ascii_lowercase();
    if name.ends_with(CACHE_LOCK_SUFFIX) || name.ends_with(CACHE_STAGE_SUFFIX) {
        return Err(invalid("updater sidecar suffixes are reserved"));
    }
    Ok(path)
}

pub(super) fn checked_path(path: &Path) -> io::Result<(File, std::ffi::OsString)> {
    let path = cache_destination(path)?;
    let parent = path.parent().unwrap();
    let mut directory = open_root(parent)?;
    let mut components = parent
        .components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .peekable();
    while let Some(name) = components.next() {
        let flags = if components.peek().is_some() {
            DIRECTORY_SEARCH
        } else {
            libc::O_RDONLY
        };
        directory = open_at(&directory, &c_name(name)?, flags | libc::O_DIRECTORY)?;
    }
    check_directory(&directory.metadata()?)?;
    Ok((directory, path.file_name().unwrap().to_os_string()))
}
fn open_root(parent: &Path) -> io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(
            libc::O_DIRECTORY
                | if parent == Path::new("/") {
                    libc::O_RDONLY
                } else {
                    DIRECTORY_SEARCH
                },
        )
        .open("/")
}
pub(super) fn check_directory(metadata: &Metadata) -> io::Result<()> {
    if metadata.mode() & 0o002 != 0 {
        return Err(invalid("destination directory must not be world-writable"));
    }
    Ok(())
}

pub(super) fn stamp(metadata: &Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (
        metadata.dev(),
        metadata.ino(),
        metadata.len(),
        metadata.mtime(),
        metadata.mtime_nsec(),
        metadata.ctime(),
        metadata.ctime_nsec(),
    )
}

pub(super) fn hash(file: &mut File) -> io::Result<blake3::Hash> {
    if file.metadata()?.len() > MAX_BYTES {
        return Err(invalid("existing rule file exceeds 64 MiB"));
    }
    let mut digest = blake3::Hasher::new();
    let mut reader = file.take(MAX_BYTES + 1);
    let mut bytes = 0;
    let mut buffer = [0; 16 * 1024];
    loop {
        let count = reader.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        bytes += count as u64;
        if bytes > MAX_BYTES {
            return Err(invalid("existing rule file exceeds 64 MiB"));
        }
        digest.update(&buffer[..count]);
    }
    Ok(digest.finalize())
}
