use super::*;
use std::os::{fd::AsRawFd, unix::net::UnixStream};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UdpSocket, UnixStream as AsyncStream},
    time::{Duration, timeout},
};
pub(super) async fn exercise() {
    let (mut peer, duplicate) = pair();
    let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (stop, shutdown) = oneshot::channel();
    let service = start(duplicate, shutdown);
    let result = timeout(Duration::from_secs(5), exchange(&mut peer, &echo)).await;
    let _ = stop.send(());
    timeout(Duration::from_secs(5), service)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    result.unwrap();
    assert_eq!(peer.read(&mut [0]).await.unwrap(), 0);
}
fn pair() -> (AsyncStream, std::os::fd::OwnedFd) {
    let (peer, original) = UnixStream::pair().unwrap();
    assert!(crate::tun::duplicate_mobile_tun_fd(-1).is_err());
    let duplicate = crate::tun::duplicate_mobile_tun_fd(original.as_raw_fd()).unwrap();
    assert_ne!(
        unsafe { libc::fcntl(duplicate.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
        0
    );
    drop(original);
    peer.set_nonblocking(true).unwrap();
    (AsyncStream::from_std(peer).unwrap(), duplicate)
}
fn start(
    duplicate: std::os::fd::OwnedFd,
    shutdown: oneshot::Receiver<()>,
) -> JoinHandle<io::Result<()>> {
    tokio::spawn(start_from_source(
        r#"{
            "version": 1,
            "inbounds": {
                "mobile": {"tun": {"device_name": "AndroidFd"}, "routing": "main"}
            },
            "routing": {
                "main": {"rules": [], "default": {"type": "route", "target": "direct"}}
            }
        }"#,
        shutdown,
        TunnelSource::AttachedFd(duplicate),
    ))
}
async fn exchange(peer: &mut AsyncStream, echo: &UdpSocket) {
    let target = echo.local_addr().unwrap();
    let source = "192.0.2.4:40001".parse().unwrap();
    let packet = crate::ip_stack::udp_packet::build_udp_packet(b"request", source, target).unwrap();
    peer.write_all(&packet).await.unwrap();
    let mut buffer = [0; 64];
    let (len, sender) = echo.recv_from(&mut buffer).await.unwrap();
    assert_eq!(&buffer[..len], b"request");
    echo.send_to(b"reply", sender).await.unwrap();
    let expected = crate::ip_stack::udp_packet::build_udp_packet(b"reply", target, source).unwrap();
    let mut received = vec![0; expected.len()];
    peer.read_exact(&mut received).await.unwrap();
    assert_eq!(&received[..], &expected[..]);
}
