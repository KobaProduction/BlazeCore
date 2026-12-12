use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

pub(crate) const MAX_CONFIG_FILE_BYTES: u64 = 8 * 1024 * 1024;
pub(super) const MAX_CONFIG_BATCH_BYTES: u64 = 32 * 1024 * 1024;
pub(crate) const MAX_PEM_BYTES: u64 = 1024 * 1024;
pub(crate) const MAX_NAMED_PEM_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const NAMED_PEM_LIMIT_MESSAGE: &str = "combined named PEM data exceeds 32 MiB";

#[derive(Clone, Copy)]
struct Limit {
    bytes: u64,
    message: &'static str,
}

impl Limit {
    fn check(self, size: u64) -> io::Result<()> {
        if size > self.bytes {
            return Err(invalid(self.message));
        }
        Ok(())
    }

    fn read_file(self, file: File, size: u64) -> io::Result<Vec<u8>> {
        self.check(size)?;
        let mut bytes = Vec::with_capacity((size + 1) as usize);
        file.take(self.bytes + 1).read_to_end(&mut bytes)?;
        self.check(bytes.len() as u64)?;
        Ok(bytes)
    }
}

const CONFIG_FILE: Limit = Limit {
    bytes: MAX_CONFIG_FILE_BYTES,
    message: "configuration file exceeds 8 MiB",
};
const PEM_FILE: Limit = Limit {
    bytes: MAX_PEM_BYTES,
    message: "PEM file exceeds 1 MiB",
};

enum ConfigInput {
    Regular(Vec<u8>),
    #[cfg(unix)]
    Pipe(File),
}

pub(super) async fn read_config(path: &str, remaining: u64) -> io::Result<Vec<u8>> {
    let limit = if remaining < CONFIG_FILE.bytes {
        Limit {
            bytes: remaining,
            message: "combined configuration files exceed 32 MiB",
        }
    } else {
        CONFIG_FILE
    };
    let path = path.to_owned();
    let input = tokio::task::spawn_blocking(move || open_config(Path::new(&path), limit))
        .await
        .map_err(io::Error::other)??;
    match input {
        ConfigInput::Regular(bytes) => Ok(bytes),
        #[cfg(unix)]
        ConfigInput::Pipe(file) => read_config_pipe(file, limit).await,
    }
}

fn open_config(path: &Path, limit: Limit) -> io::Result<ConfigInput> {
    let file = open_input(path)?;
    let metadata = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if metadata.file_type().is_fifo() {
            return Ok(ConfigInput::Pipe(file));
        }
    }
    if !metadata.is_file() {
        return Err(invalid(
            "configuration source must be a regular file or Unix FIFO",
        ));
    }
    limit
        .read_file(file, metadata.len())
        .map(ConfigInput::Regular)
}

#[cfg(unix)]
async fn read_config_pipe(file: File, limit: Limit) -> io::Result<Vec<u8>> {
    #[cfg(not(target_os = "macos"))]
    use tokio::io::AsyncReadExt;
    use tokio::net::unix::pipe::Receiver;

    // Read readiness waits for the writer, and cancellation closes the receiver.
    let receiver = Receiver::from_file(file)?;
    #[cfg(target_os = "macos")]
    let bytes = read_pipe_without_eof_readiness(receiver, limit.bytes + 1).await?;
    #[cfg(not(target_os = "macos"))]
    let bytes = {
        let mut bytes = Vec::new();
        receiver
            .take(limit.bytes + 1)
            .read_to_end(&mut bytes)
            .await?;
        bytes
    };
    limit.check(bytes.len() as u64)?;
    Ok(bytes)
}

#[cfg(any(target_os = "macos", all(test, unix)))]
async fn read_pipe_without_eof_readiness(
    mut receiver: tokio::net::unix::pipe::Receiver,
    max_bytes: u64,
) -> io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;

    let mut first = [0];
    if receiver.read(&mut first).await? == 0 {
        return Ok(Vec::new());
    }

    // Darwin wakes the reader for data but may omit the last writer's close event.
    // Once data arrives, probe the still-nonblocking descriptor for EOF directly.
    let mut tail = File::from(receiver.into_nonblocking_fd()?).take(max_bytes - 1);
    let mut bytes = Vec::from(first);
    loop {
        match tail.read_to_end(&mut bytes) {
            Ok(_) => return Ok(bytes),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            Err(error) => return Err(error),
        }
    }
}

pub(crate) fn read_pem_file(path: &Path) -> io::Result<String> {
    pem_utf8(read_pem_bytes(path)?)
}

pub(crate) fn read_pem_bytes(path: &Path) -> io::Result<Vec<u8>> {
    read_pem(path, PEM_FILE)
}

pub(super) fn read_named_pem_file(path: &Path, remaining: usize) -> io::Result<String> {
    let limit = if remaining < MAX_PEM_BYTES as usize {
        Limit {
            bytes: remaining as u64,
            message: NAMED_PEM_LIMIT_MESSAGE,
        }
    } else {
        PEM_FILE
    };
    pem_utf8(read_pem(path, limit)?)
}

fn read_pem(path: &Path, limit: Limit) -> io::Result<Vec<u8>> {
    let file = open_input(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(invalid("PEM source must be a regular file"));
    }
    limit.read_file(file, metadata.len())
}

fn pem_utf8(bytes: Vec<u8>) -> io::Result<String> {
    String::from_utf8(bytes).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

fn open_input(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // Follow symlinks for rotations and inspect the opened target before reading.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_DISK, GetFileType};

        // SAFETY: the live file owns the handle for the duration of this call.
        if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK {
            return Err(invalid("configuration and PEM sources must be disk files"));
        }
    }
    Ok(file)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn nonblocking_pipe_tail_reads_until_writer_closes() {
        use tokio::io::AsyncWriteExt;

        let (mut writer, receiver) = tokio::net::unix::pipe::pipe().unwrap();
        writer.write_all(b"a").await.unwrap();
        let mut read = std::pin::pin!(read_pipe_without_eof_readiness(receiver, 4));
        assert!(futures::poll!(&mut read).is_pending());
        writer.write_all(b"bc").await.unwrap();
        drop(writer);
        assert_eq!(read.await.unwrap(), b"abc");
    }
}
