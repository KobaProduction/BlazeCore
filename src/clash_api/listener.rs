use std::io;
use std::sync::Arc;
use std::time::Duration;

use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};

use super::ApiState;
use crate::config::{BindLocation, ClashApiConfig};

pub(super) enum Bound {
    #[cfg(windows)]
    Pipe(
        tokio::net::windows::named_pipe::NamedPipeServer,
        Arc<ClashApiConfig>,
    ),
    Tcp(tokio::net::TcpListener, Arc<ClashApiConfig>),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener, Arc<ClashApiConfig>, SocketOwner),
}

pub(super) async fn bind(
    configs: &[ClashApiConfig],
    egress: &crate::socket_util::EgressSockets,
) -> io::Result<Vec<Bound>> {
    let mut bound = Vec::new();
    for config in configs {
        println!("Starting Clash API controller at {}", config.bind);
        let config = Arc::new(config.clone());
        bind_config(&mut bound, config, egress).await?;
    }
    Ok(bound)
}
async fn bind_config(
    bound: &mut Vec<Bound>,
    config: Arc<ClashApiConfig>,
    egress: &crate::socket_util::EgressSockets,
) -> io::Result<()> {
    match &config.bind {
        BindLocation::Address(_) => bind_tcp(bound, &config, egress).await?,
        #[cfg(windows)]
        BindLocation::Path(path) if config.management_api && bound.len() < 16 => {
            bound.push(Bound::Pipe(local_pipe(path, true)?, config.clone()));
        }
        #[cfg(unix)]
        BindLocation::Path(path) => {
            check_limit(bound)?;
            let (listener, owner) = SocketOwner::bind(path).await?;
            bound.push(Bound::Unix(listener, config.clone(), owner));
        }
        _ => return Err(unsupported_listener()),
    }
    Ok(())
}
fn unsupported_listener() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        "unsupported Clash API listener",
    )
}
fn check_limit(bound: &[Bound]) -> io::Result<()> {
    if bound.len() >= 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Clash API exceeds 16 sockets",
        ));
    }
    Ok(())
}
async fn addresses(
    config: &ClashApiConfig,
    egress: &crate::socket_util::EgressSockets,
) -> io::Result<Vec<std::net::SocketAddr>> {
    let BindLocation::Address(addresses) = &config.bind else {
        unreachable!()
    };
    let addresses = addresses.clone();
    let resolver_policy = egress.clone();
    tokio::task::spawn_blocking(move || {
        let mut sockets = Vec::new();
        for address in addresses.iter() {
            sockets.extend(address.to_socket_addrs_for(&resolver_policy)?);
        }
        Ok::<_, io::Error>(sockets)
    })
    .await
    .map_err(io::Error::other)?
}
async fn bind_tcp(
    bound: &mut Vec<Bound>,
    config: &Arc<ClashApiConfig>,
    egress: &crate::socket_util::EgressSockets,
) -> io::Result<()> {
    for socket in addresses(config, egress).await? {
        check_limit(bound)?;
        if !socket.ip().is_loopback() {
            log::warn!(
                "Clash API is exposed on plaintext TCP at {socket}; use a firewall and TLS termination"
            );
        }
        bound.push(Bound::Tcp(
            egress.tcp_listener(socket, 1024, None)?,
            config.clone(),
        ));
    }
    Ok(())
}
pub(super) async fn serve(bound: Bound, state: Arc<ApiState>) {
    match bound {
        #[cfg(windows)]
        Bound::Pipe(listener, config) => serve_pipe(listener, config, state).await,
        Bound::Tcp(listener, config) => loop {
            let accepted = tokio::select! { _ = state.cancel.cancelled() => break, _result = listener.accept() => _result };
            admit(accepted.map(|(stream, _)| stream), "TCP", &config, &state).await;
        },
        #[cfg(unix)]
        Bound::Unix(listener, config, _owner) => loop {
            let accepted = tokio::select! { _ = state.cancel.cancelled() => break, _result = listener.accept() => _result };
            admit(accepted.map(|(stream, _)| stream), "Unix", &config, &state).await;
        },
    }
}

#[cfg(windows)]
fn local_pipe(
    path: &std::path::Path,
    first: bool,
) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    tokio::net::windows::named_pipe::ServerOptions::new()
        .first_pipe_instance(first)
        .reject_remote_clients(true)
        .create(path)
}

#[cfg(windows)]
async fn serve_pipe(
    mut listener: tokio::net::windows::named_pipe::NamedPipeServer,
    config: Arc<ClashApiConfig>,
    state: Arc<ApiState>,
) {
    let BindLocation::Path(path) = &config.bind else {
        return;
    };
    loop {
        let connected = tokio::select! {
            _ = state.cancel.cancelled() => return,
            _result = listener.connect() => _result,
        };
        // Keep ownership of the name while handing the previous instance to Hyper.
        let next = match local_pipe(path, false) {
            Ok(next) => next,
            Err(error) => {
                log::warn!("Management pipe unavailable: {error}");
                return;
            }
        };
        admit(connected.map(|()| listener), "pipe", &config, &state).await;
        listener = next;
    }
}

async fn admit<T>(
    accepted: io::Result<T>,
    transport: &str,
    config: &Arc<ClashApiConfig>,
    state: &Arc<ApiState>,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let stream = match accepted {
        Ok(stream) => stream,
        Err(error) => {
            log::warn!("Clash API {transport} accept failed: {error}");
            tokio::time::sleep(Duration::from_millis(100)).await;
            return;
        }
    };
    if let Ok(permit) = state.runtime.connections.clone().try_acquire_owned() {
        state
            .tasks
            .spawn(connection(stream, config.clone(), state.clone(), permit));
    }
}

async fn connection<T>(
    stream: T,
    config: Arc<ClashApiConfig>,
    state: Arc<ApiState>,
    permit: tokio::sync::OwnedSemaphorePermit,
) where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let cancelled = state.cancel.child_token();
    let permit = Arc::new(permit);
    let service = service_fn({
        let state = state.clone();
        let cancelled = cancelled.clone();
        move |request| {
            super::router::serve(
                request,
                config.clone(),
                state.clone(),
                cancelled.clone(),
                permit.clone(),
            )
        }
    });
    let builder = http_builder();
    tokio::select! { _ = cancelled.cancelled() => {}, _ = builder.serve_connection(TokioIo::new(stream),service).with_upgrades() => {} }
}

fn http_builder() -> hyper::server::conn::http1::Builder {
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(15))
        .max_buf_size(64 * 1024);
    builder
}

#[cfg(unix)]
pub(super) struct SocketOwner {
    path: std::path::PathBuf,
    lock: std::fs::File,
    device: u64,
    inode: u64,
}

#[cfg(unix)]
impl SocketOwner {
    async fn bind(path: &std::path::Path) -> io::Result<(tokio::net::UnixListener, Self)> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let path = crate::control::store::absolute_path(path)?;
        let uid = unsafe { libc::geteuid() };
        Self::check_parent(&path, uid)?;
        let lock = Self::lock(&path, uid)?;
        Self::clear_stale(&path, uid).await?;
        let listener = tokio::net::UnixListener::bind(&path)?;
        let metadata = std::fs::symlink_metadata(&path)?;
        let owner = Self {
            path,
            lock,
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        std::fs::set_permissions(&owner.path, std::fs::Permissions::from_mode(0o600))?;
        Ok((listener, owner))
    }
    fn check_parent(path: &std::path::Path, uid: u32) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let parent = std::fs::metadata(path.parent().unwrap())?;
        if parent.uid() != uid || parent.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Clash Unix socket parent must be private and owned by the current user",
            ));
        }
        Ok(())
    }
    fn lock(path: &std::path::Path, uid: u32) -> io::Result<std::fs::File> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(crate::control::store::lock_path(path))?;
        let metadata = lock.metadata()?;
        if !metadata.is_file() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe Clash Unix socket ownership lock",
            ));
        }
        lock.try_lock().map_err(io::Error::other)?;
        Ok(lock)
    }
    async fn clear_stale(path: &std::path::Path, uid: u32) -> io::Result<()> {
        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        Self::ensure_owned(&metadata, uid)?;
        match tokio::net::UnixStream::connect(path).await {
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                Self::remove(path, metadata)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "Clash Unix socket is active or cannot be proven stale",
            )),
        }
    }

    fn ensure_owned(metadata: &std::fs::Metadata, uid: u32) -> io::Result<()> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if !metadata.file_type().is_socket() || metadata.uid() != uid {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "refusing to replace a non-owned socket path",
            ));
        }
        Ok(())
    }
    fn remove(path: &std::path::Path, metadata: std::fs::Metadata) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;
        let current = std::fs::symlink_metadata(path)?;
        if current.dev() != metadata.dev() || current.ino() != metadata.ino() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "socket path changed during stale check",
            ));
        }
        std::fs::remove_file(path)
    }
}

#[cfg(unix)]
impl Drop for SocketOwner {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if std::fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            metadata.file_type().is_socket()
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
        }) {
            let _ = std::fs::remove_file(&self.path);
        }
        let _ = self.lock.unlock();
    }
}

#[cfg(all(test, windows))]
#[tokio::test]
async fn management_pipe_has_exclusive_local_name() {
    use tokio::net::windows::named_pipe::ClientOptions;
    let path = std::path::PathBuf::from(format!(r"\\.\pipe\blazecore-{:032x}", std::process::id()));
    let mut fields =
        serde_json::json!({"clash_api_path":path, "secret":"x".repeat(64), "management_api":true});
    assert!(serde_json::from_value::<ClashApiConfig>(fields.clone()).is_ok());
    fields["clash_api_path"] = serde_json::json!(r"\\.\pipe\other");
    assert!(serde_json::from_value::<ClashApiConfig>(fields).is_err());
    let server = local_pipe(&path, true).unwrap();
    assert!(local_pipe(&path, true).is_err());
    let _client = ClientOptions::new().open(&path).unwrap();
    server.connect().await.unwrap();
    let _next = local_pipe(&path, false).unwrap();
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

    #[tokio::test]
    async fn bind_enforces_socket_limit_for_unix_after_tcp() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.path().join("api.sock");
        let tcp: ClashApiConfig =
            serde_json::from_str(r#"{"clash_api_address":"127.0.0.1:0","secret":"test"}"#).unwrap();
        let unix = ClashApiConfig {
            bind: BindLocation::Path(path.clone()),
            ..tcp.clone()
        };
        let mut configs = vec![tcp; 16];
        configs.push(unix);
        let error = bind(&configs, &crate::socket_util::EgressSockets::Standalone)
            .await
            .err()
            .expect("17 sockets must be rejected");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn unix_socket_ownership_preserves_files_and_reclaims_only_stale_sockets() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.path().join("api.sock");
        refuse_live(directory.path(), &path).await;
        let (listener, mut owner) = SocketOwner::bind(&path).await.unwrap();
        let metadata = std::fs::metadata(&path).unwrap();
        assert!(metadata.file_type().is_socket());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert!(SocketOwner::bind(&path).await.is_err());
        drop(listener);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        // Models inode reuse without depending on the filesystem's allocation order.
        owner.inode = std::fs::symlink_metadata(&path).unwrap().ino();
        drop(owner);
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
    }

    async fn refuse_live(directory: &std::path::Path, path: &std::path::Path) {
        std::fs::write(path, b"keep").unwrap();
        assert!(SocketOwner::bind(path).await.is_err());
        assert_eq!(std::fs::read(path).unwrap(), b"keep");
        std::fs::remove_file(path).unwrap();
        std::os::unix::fs::symlink(directory.join("absent"), path).unwrap();
        assert!(SocketOwner::bind(path).await.is_err());
        assert!(std::fs::symlink_metadata(path).unwrap().is_symlink());
        std::fs::remove_file(path).unwrap();
        let active = tokio::net::UnixListener::bind(path).unwrap();
        assert!(SocketOwner::bind(path).await.is_err());
        drop(active);
    }

    #[tokio::test]
    async fn unix_socket_cleanup_preserves_replacement_sockets() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = directory.path().join("api.sock");
        let (listener, owner) = SocketOwner::bind(&path).await.unwrap();
        // Keeps the original inode allocated while replacing its path.
        std::fs::rename(&path, directory.path().join("retired.sock")).unwrap();
        let replacement = tokio::net::UnixListener::bind(&path).unwrap();
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(metadata.dev(), owner.device);
        assert_ne!(metadata.ino(), owner.inode);
        drop(owner);
        let retained = std::fs::symlink_metadata(&path).unwrap();
        assert!(retained.file_type().is_socket());
        assert_eq!(retained.ino(), metadata.ino());
        drop(replacement);
        drop(listener);
    }
}
