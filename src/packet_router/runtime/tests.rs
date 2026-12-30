use super::super::PortConfig;
use super::*;
use blazecore_domain::packet_routing::{Kind, Prefix, Table};

fn port(index: usize) -> PortConfig {
    PortConfig {
        name: format!("site-{index}"),
        kind: Kind::Tunnel,
        mtu: 1408,
        local: vec![format!("10.{index}.0.1").parse().unwrap()],
        sources: vec![format!("10.{index}.0.0/24").parse().unwrap()],
        destinations: vec![format!("10.{index}.0.0/24").parse().unwrap()],
        remote_sources: Vec::new(),
        rules: None,
        handle: PortHandle::new(),
    }
}
fn plan(ports: Vec<PortConfig>) -> Plan {
    let table = Table::new(vec![
        (
            Prefix::new("10.1.0.0".parse().unwrap(), 24).unwrap(),
            Port(0),
        ),
        (
            Prefix::new("10.2.0.0".parse().unwrap(), 24).unwrap(),
            Port(1),
        ),
    ])
    .unwrap();
    Plan {
        ports,
        table,
        devices: Vec::new(),
        forbidden: Vec::new(),
    }
}
fn router() -> (Router, Vec<mpsc::Receiver<PacketBuffer>>) {
    let mut receivers = Vec::new();
    let mut egress = Vec::new();
    let mut ports = Vec::new();
    for index in 1..=2 {
        let (sender, receiver) = mpsc::channel(QUEUE_PACKETS);
        egress.push(sender);
        receivers.push(receiver);
        ports.push(port(index));
    }
    (
        Router {
            routes: None,
            plan: plan(ports),
            egress,
            budget: Arc::new(Semaphore::new(QUEUE_BYTES)),
            drops: Arc::default(),
            control: Mutex::new(ControlLimit::new()),
        },
        receivers,
    )
}

#[test]
fn authenticated_source_is_owned_by_ingress_and_link_local_is_port_scoped() {
    let (mut router, _) = router();
    let bytes = super::super::tests::v4(&[1; 8], 0, 253);
    let header = packet::parse(&bytes).unwrap();
    assert_owner(&router, header);
    assert_wrong_port(&mut router, header);
    assert_link_local(&mut router, header);
}
fn assert_owner(router: &Router, header: Header) {
    let context = PacketContext {
        view: None,
        router,
        ingress: Port(0),
        header,
    };
    assert!(context.authenticated_source());
    assert_eq!(
        application::decide(&context),
        Selection::Forward(Forward {
            port: Port(1),
            decrement_hop: true
        })
    );
}
fn assert_wrong_port(router: &mut Router, header: Header) {
    let wrong = PacketContext {
        view: None,
        router,
        ingress: Port(1),
        header,
    };
    assert!(!wrong.authenticated_source());
    router.plan.ports[1]
        .sources
        .push("0.0.0.0/0".parse().unwrap());
    let broad_upstream = PacketContext {
        view: None,
        router,
        ingress: Port(1),
        header,
    };
    assert!(!broad_upstream.authenticated_source());
}
fn overlapping_link_local() -> Table {
    Table::new(vec![
        (
            Prefix::new("169.254.0.0".parse().unwrap(), 15).unwrap(),
            Port(1),
        ),
        (
            Prefix::new("10.2.0.0".parse().unwrap(), 24).unwrap(),
            Port(1),
        ),
    ])
    .unwrap()
}

fn assert_link_local(router: &mut Router, header: Header) {
    router.plan.ports[0]
        .sources
        .push("169.254.0.0/16".parse().unwrap());
    let header = Header {
        source: "169.254.1.2".parse().unwrap(),
        ..header
    };
    router.plan.table = overlapping_link_local();
    let scoped = PacketContext {
        view: None,
        router,
        ingress: Port(0),
        header,
    };
    assert!(scoped.authenticated_source());
    assert_eq!(application::decide(&scoped), Selection::Block);
}

#[test]
fn full_egress_drops_without_blocking_another_port_and_memory_is_released() {
    let (router, mut receivers) = router();
    for _ in 0..QUEUE_PACKETS + 1 {
        router.output(Port(0), PacketBuffer::copy_from_slice(&[1; 8]));
    }
    assert_eq!(router.drops.load(Ordering::Relaxed), 1);
    router.output(Port(1), PacketBuffer::copy_from_slice(&[2; 8]));
    assert_eq!(&*receivers[1].try_recv().unwrap(), &[2; 8]);
    drop(receivers);
    assert_eq!(router.budget.available_permits(), QUEUE_BYTES);
}

#[test]
fn control_errors_are_rate_limited() {
    let mut limiter = ControlLimit::new();
    for _ in 0..CONTROL_PER_SECOND {
        assert!(limiter.admit());
    }
    assert!(!limiter.admit());
    limiter.since -= Duration::from_secs(1);
    assert!(limiter.admit());
}

struct MockPackets {
    input: std::collections::VecDeque<PacketBuffer>,
    output: mpsc::Sender<Vec<u8>>,
}
impl crate::ip_stack::packet_io::PacketIo for MockPackets {
    fn receive(&mut self) -> io::Result<Option<PacketBuffer>> {
        Ok(self.input.pop_front())
    }
    #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
    fn send_ip(&self, bytes: &[u8]) -> io::Result<()> {
        self.output
            .try_send(bytes.to_vec())
            .map_err(io::Error::other)
    }
    fn send_stack(
        &self,
        bytes: &mut [u8],
        segment: Option<std::num::NonZeroU16>,
    ) -> io::Result<bool> {
        assert!(segment.is_none());
        Ok(self.output.try_send(bytes.to_vec()).is_ok())
    }
    #[cfg(any(feature = "flow-stack", not(target_os = "linux")))]
    fn max_ipv4_tcp_segmented_packet(&self) -> Option<usize> {
        None
    }
    fn wait(
        &self,
        wake: &crate::ip_stack::wake::WakeReceiver,
        delay: Option<Duration>,
    ) -> io::Result<bool> {
        wake.wait(-1, delay.or(Some(Duration::from_millis(10))))
    }
}

fn tun_fixture() -> (Prepared, PortHandle, PortHandle) {
    let (router, _) = router();
    let mut plan = router.plan;
    plan.ports[0].kind = Kind::Host;
    // A raw client's local tunnel address is also the host TUN address.
    // Reverse traffic must reach the OS instead of local ICMP handling.
    let host_address = "10.1.0.5".parse().unwrap();
    plan.ports[0].local = vec![host_address];
    plan.ports[1].local.push(host_address);
    let host = plan.ports[0].handle.clone();
    let tunnel = plan.ports[1].handle.clone();
    let prepared = Prepared {
        plan,
        #[cfg(any(feature = "wireguard", feature = "amneziawg"))]
        providers: Vec::new(),
    };
    (prepared, host, tunnel)
}

struct Pump {
    _shutdown: tokio::sync::oneshot::Sender<()>,
    worker: tokio::task::JoinHandle<io::Result<()>>,
    received: mpsc::Receiver<Vec<u8>>,
}
impl Pump {
    fn mock(bytes: &[u8]) -> (MockPackets, mpsc::Receiver<Vec<u8>>) {
        let (output, received) = mpsc::channel(8);
        let device = MockPackets {
            input: [PacketBuffer::copy_from_slice(bytes)].into(),
            output,
        };
        (device, received)
    }
    async fn start(host: PortHandle, bytes: &[u8]) -> Self {
        let (device, received) = Self::mock(bytes);
        let (_shutdown, shutdown) = tokio::sync::oneshot::channel();
        let (ready, started) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(async move {
            let wake = Wake::new().unwrap();
            super::super::tun::run(device, host, wake, shutdown, &mut Some(ready)).await
        });
        started.await.unwrap().unwrap();
        Self {
            _shutdown,
            worker,
            received,
        }
    }

    async fn check_reverse(&mut self, remote: &mut Attachment, bytes: &[u8]) {
        let mut reverse = bytes.to_vec();
        reverse[12..16].copy_from_slice(&bytes[16..20]);
        reverse[16..20].copy_from_slice(&bytes[12..16]);
        reverse[8] = 1;
        packet::update_v4_checksum(&mut reverse[..20]);
        remote
            .input
            .send(PacketBuffer::copy_from_slice(&reverse))
            .await
            .unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), self.received.recv())
                .await
                .unwrap()
                .unwrap(),
            reverse
        );
    }

    async fn check_shutdown(self) {
        let error = tokio::time::timeout(Duration::from_secs(2), self.worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }
}
#[tokio::test]
async fn portable_tun_pump_carries_unsolicited_reverse_and_stops_on_generation_shutdown() {
    let (prepared, host, tunnel) = tun_fixture();
    let mut running = prepared.start().await.unwrap();
    assert_eq!(
        prepared.start().await.err().unwrap().kind(),
        io::ErrorKind::AlreadyExists
    );
    let mut remote = tunnel.attach(Wake::new().unwrap().0).unwrap();
    let bytes = super::super::tests::v4(&[5; 8], 0, 253);
    let mut pump = Pump::start(host, &bytes).await;
    check_forward(&mut remote, &bytes).await;
    pump.check_reverse(&mut remote, &bytes).await;
    running.stop().await;
    pump.check_shutdown().await;
    check_replacement(prepared, tunnel, running).await;
}
async fn check_forward(remote: &mut Attachment, bytes: &[u8]) {
    let forwarded = tokio::time::timeout(Duration::from_secs(2), remote.output.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&*forwarded, bytes);
}
async fn check_replacement(prepared: Prepared, tunnel: PortHandle, running: Running) {
    assert!(tunnel.attach(Wake::new().unwrap().0).is_err());
    let mut replacement = prepared.start().await.unwrap();
    drop(running);
    assert!(tunnel.attach(Wake::new().unwrap().0).is_ok());
    replacement.stop().await;
}
