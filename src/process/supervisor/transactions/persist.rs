//! Explicit save only. Composite sources and generated fields remain read-only.
use crate::config::{self, ConfigSource, input::MAX_CONFIG_FILE_BYTES};
use std::{
    fs,
    io::{self, Read, Write},
    path::Path,
    sync::Arc,
};

pub(super) async fn save(
    path: &str,
    saved: Arc<ConfigSource>,
    active: Arc<ConfigSource>,
) -> io::Result<Arc<ConfigSource>> {
    let path = path.to_owned();
    config::blocking_compile(move || persist(Path::new(&path), &saved, &active).map(Arc::new)).await
}

fn read(path: &Path) -> io::Result<String> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file()
        || meta.len() > MAX_CONFIG_FILE_BYTES
        || meta.permissions().readonly()
    {
        return Err(io::Error::other(
            "expected writable regular configuration file",
        ));
    }
    let mut text = String::new();
    fs::File::open(path)?
        .take(MAX_CONFIG_FILE_BYTES + 1)
        .read_to_string(&mut text)?;
    if text.len() as u64 > MAX_CONFIG_FILE_BYTES {
        return Err(io::Error::other("configuration exceeds size limit"));
    }
    Ok(text)
}

fn persist(path: &Path, saved: &ConfigSource, active: &ConfigSource) -> io::Result<ConfigSource> {
    let original = read(path)?;
    if &ConfigSource::from_file_text(&original, path)? != saved {
        return Err(io::Error::other("configuration changed on disk"));
    }
    let raw = active
        .original()
        .ok_or_else(|| io::Error::other("edit requires a preset source change"))?;
    let text = serde_json::to_string_pretty(raw)?;
    let next = ConfigSource::from_file_text(&text, path)?;
    if text.len() as u64 > MAX_CONFIG_FILE_BYTES || next.document() != active.document() {
        return Err(io::Error::other(
            "saved source would not match active configuration",
        ));
    }
    write_config(path, &original, &text)?;
    Ok(next)
}

fn write_config(path: &Path, original: &str, text: &str) -> io::Result<()> {
    let tmp = path.with_file_name(format!(".blazecore-{:032x}.tmp", rand::random::<u128>()));
    let mut file = open_temp(&tmp)?;
    let result = (|| {
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        if read(path)? != original {
            return Err(io::Error::other("concurrent configuration change"));
        }
        replace(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
fn open_temp(tmp: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.write(true).create_new(true).open(tmp)
}

#[cfg(not(windows))]
fn replace(tmp: &Path, path: &Path) -> io::Result<()> {
    fs::rename(tmp, path)
}

#[cfg(windows)]
fn replace(tmp: &Path, path: &Path) -> io::Result<()> {
    use std::ptr::null_mut;
    let target = wide(path);
    let source = wide(tmp);
    // SAFETY: both UTF-16 paths are terminated and live for the duration of this call.
    // ReplaceFile preserves the destination DACL and fails if it cannot be merged.
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::ReplaceFileW(
            target.as_ptr(),
            source.as_ptr(),
            std::ptr::null(),
            0,
            null_mut(),
            null_mut(),
        )
    };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
#[cfg(windows)]
fn wide(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain([0]).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_config_save_checks_disk_before_replacing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let text = r#"{"version":1}"#;
        fs::write(&path, text).unwrap();
        let old = ConfigSource::from_file_text(text, &path).unwrap();
        let next = old.replacement(serde_json::json!({"version":1,"outbounds":{"plain":{"protocol":{"type":"direct"}}}})).unwrap();
        assert_eq!(read(&path).unwrap(), text);
        let saved = persist(&path, &old, &next).unwrap();
        assert_eq!(saved.document(), next.document());
        let written = read(&path).unwrap();
        assert!(persist(&path, &old, &old).is_err());
        assert_eq!(read(&path).unwrap(), written);
    }
}
