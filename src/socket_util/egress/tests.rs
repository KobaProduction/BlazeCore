use std::{sync::mpsc, time::Duration};

use super::*;

#[test]
fn revocation_rejects_in_flight_callback_without_affecting_replacement() {
    let (previous, waiting, release) = blocking_protection();
    let replacement = replacement();
    std::thread::scope(|scope| {
        let in_flight = scope.spawn(|| previous.protect(5));
        waiting.recv_timeout(Duration::from_secs(5)).unwrap();
        previous.revoke();
        replacement.protect(7).unwrap();
        release.send(()).unwrap();
        assert_eq!(
            in_flight.join().unwrap().unwrap_err().kind(),
            io::ErrorKind::NotConnected
        );
    });
    assert_eq!(
        previous.protect(6).unwrap_err().kind(),
        io::ErrorKind::NotConnected
    );
    replacement.protect(7).unwrap();
}
fn blocking_protection() -> (EgressSockets, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (entered, waiting) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let released = parking_lot::Mutex::new(released);
    let previous =
        EgressSockets::required(Arc::new(crate::tun::FnSocketProtector::new(move |_| {
            entered.send(()).unwrap();
            released
                .lock()
                .recv_timeout(Duration::from_secs(5))
                .unwrap();
            Ok(())
        })));
    (previous, waiting, release)
}
fn replacement() -> EgressSockets {
    EgressSockets::required(Arc::new(crate::tun::FnSocketProtector::new(|fd| {
        assert_eq!(fd, 7);
        Ok(())
    })))
}
#[tokio::test]
async fn protected_tcp_and_udp_constructors_surface_callback_error() {
    let denied = EgressSockets::required(Arc::new(crate::tun::FnSocketProtector::new(|_| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "test protector denied socket",
        ))
    })));
    let peer = "127.0.0.1:9".parse().unwrap();
    let tcp = denied.tcp_for(None, peer).unwrap_err();
    let udp = denied.udp_for(peer, None).unwrap_err();
    let hostname = denied.hostname_udp(None).unwrap_err();
    for error in [tcp, udp, hostname] {
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(error.to_string(), "test protector denied socket");
    }
}
