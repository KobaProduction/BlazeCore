//! Worker lifecycle and the polling loop for a single packet device.
use super::*;

pub(super) struct Worker {
    pub channels: StackChannels,
    pub running: Arc<AtomicBool>,
    pub pending: PendingResponses,
    pub wake: Wake,
    pub reader: WakeReceiver,
}

impl Worker {
    pub(super) fn spawn(
        self,
        device: impl PacketIo,
        config: StackConfig,
        completion_tx: oneshot::Sender<io::Result<()>>,
    ) -> io::Result<JoinHandle<()>> {
        thread::Builder::new()
            .name("blazecore-smoltcp-direct".to_owned())
            .spawn(move || {
                // Publish completion before dropping the UDP return channel, so a
                // worker's channel error cannot hide the stack's exit result.
                let mut udp_response_rx = None;
                let running = self.running.clone();
                let result = panic::catch_unwind(AssertUnwindSafe(|| {
                    Driver::new(device, config, self).run(&mut udp_response_rx)
                }))
                .unwrap_or_else(panic_error);
                running.store(false, Ordering::Relaxed);
                let _ = completion_tx.send(result);
            })
    }
}
fn panic_error(panic_info: Box<dyn std::any::Any + Send>) -> io::Result<()> {
    let msg = if let Some(s) = panic_info.downcast_ref::<&str>() {
        s.to_string()
    } else if let Some(s) = panic_info.downcast_ref::<String>() {
        s.clone()
    } else {
        "Unknown panic".to_string()
    };
    Err(io::Error::other(format!(
        "TUN stack thread panicked: {msg}"
    )))
}

struct Driver<D: PacketIo> {
    device: DirectDevice<D>,
    iface: Interface,
    flows: TcpFlows,
    worker: Worker,
    config: StackConfig,
    wait_error_count: u32,
    poll_count: u64,
    last_log_time: std::time::Instant,
}
impl<D: PacketIo> Driver<D> {
    fn new(device: D, config: StackConfig, worker: Worker) -> Self {
        info!("smoltcp direct stack thread initializing...");
        let mut device = DirectDevice::with_io(device, usize::from(config.mtu));
        let iface = direct_interface(&mut device);
        let flows = TcpFlows {
            set: SocketSet::new(vec![]),
            sockets: HashMap::new(),
            active: HashMap::new(),
        };
        Self {
            device,
            iface,
            flows,
            worker,
            config,
            wait_error_count: 0,
            poll_count: 0,
            last_log_time: std::time::Instant::now(),
        }
    }
    fn run(mut self, udp_response_rx: &mut Option<Receiver<PacketBuffer>>) -> io::Result<()> {
        info!("smoltcp direct stack thread started, entering main loop");
        while self.worker.running.load(Ordering::Relaxed) {
            self.worker.reader.drain()?;
            let responses_written = self.write_responses(udp_response_rx)?;
            let (packets_read, packets) = self.read_batch()?;
            if !self.worker.running.load(Ordering::Relaxed) {
                break;
            }
            let local_work = self.poll(packets)?;
            if packets_read < MAX_PACKET_BATCH
                && responses_written < MAX_PACKET_BATCH
                && !local_work
            {
                self.wait()?;
            }
        }
        self.stop();
        Ok(())
    }

    fn read_batch(&mut self) -> io::Result<(usize, Vec<StackPacket>)> {
        let (packets_read, packets) =
            read_ingress_batch(&mut self.device, &self.config, &self.worker.channels.udp)?;
        if packets_read > 0 {
            self.wait_error_count = 0;
        }
        Ok((packets_read, packets))
    }
    fn write_responses(
        &self,
        udp_response_rx: &mut Option<Receiver<PacketBuffer>>,
    ) -> io::Result<usize> {
        if let Ok(mut pending) = self.worker.pending.lock()
            && let Some(rx) = pending.take()
        {
            *udp_response_rx = Some(rx);
        }
        flush_udp_responses(&self.device, udp_response_rx.as_mut())
    }
    fn poll(&mut self, packets: Vec<StackPacket>) -> io::Result<bool> {
        self.iface.poll_maintenance(stack_now());
        let input = FlowInput {
            config: &self.config,
            admission: self.worker.channels.admission.as_ref(),
            wake: &self.worker.wake,
        };
        for packet in packets {
            self.flows
                .ingest(&mut self.iface, &mut self.device, packet, &input)?;
        }
        self.pump();
        let flows = &mut self.flows;
        flush_stack_egress(&mut self.iface, &mut self.device, &mut flows.set)?;
        let local = reconcile_sockets(&mut flows.sockets, &mut flows.set, &mut flows.active);
        if let Some(ready) = self.worker.channels.ready.take() {
            let _ = ready.send(());
        }
        self.log_progress();
        Ok(local)
    }
    fn pump(&mut self) {
        let flows = &mut self.flows;
        for (&handle, info) in &mut flows.sockets {
            info.pump(
                handle,
                flows.set.get_mut::<TcpSocket>(handle),
                &self.worker.channels.tcp,
                stack_now(),
            );
        }
    }
    fn log_progress(&mut self) {
        self.poll_count += 1;
        if self.last_log_time.elapsed() >= Duration::from_secs(30) {
            debug!(
                "smoltcp direct stack: polls={}, active_sockets={}",
                self.poll_count,
                self.flows.sockets.len()
            );
            self.last_log_time = std::time::Instant::now();
        }
    }
    fn wait(&mut self) -> io::Result<()> {
        let flows = &self.flows;
        let now = stack_now();
        let delay = stack::tcp_poll_delay(
            now,
            self.iface.poll_delay(now, &flows.set),
            flows.sockets.values().map(|info| &*info.control),
        );
        wait_for_stack(
            &self.device,
            &mut self.worker.reader,
            delay.map(Into::into),
            &mut self.wait_error_count,
        )
    }
    fn stop(&mut self) {
        let flows = &mut self.flows;
        // The managed device outlives the stack. Notify established clients before releasing it.
        for handle in flows.sockets.keys() {
            flows.set.get_mut::<TcpSocket>(*handle).abort();
        }
        let _ = flush_stack_egress(&mut self.iface, &mut self.device, &mut flows.set);
        info!("smoltcp direct stack thread stopped");
    }
}

fn wait_for_stack(
    device: &DirectDevice<impl PacketIo>,
    wake: &mut WakeReceiver,
    delay: Option<Duration>,
    consecutive_errors: &mut u32,
) -> io::Result<()> {
    const MAX_WAIT_ERRORS: u32 = 10;

    #[cfg(all(unix, test))]
    if let Some(gate) = wake.before_wait.take() {
        assert!(delay.is_none(), "idle test must not rely on a timer wakeup");
        gate.pause();
    }
    match device.wait(wake, delay) {
        Ok(_) => *consecutive_errors = 0,
        Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
        Err(error) => {
            *consecutive_errors += 1;
            if *consecutive_errors >= MAX_WAIT_ERRORS {
                return Err(error);
            }
            warn!("TUN poll error ({consecutive_errors}): {error}");
        }
    }
    Ok(())
}

fn direct_interface(device: &mut DirectDevice<impl PacketIo>) -> Interface {
    let mut iface_config = InterfaceConfig::new(HardwareAddress::Ip);
    iface_config.random_seed = rand::random();

    let mut iface = Interface::new(iface_config, device, stack_now());

    iface.update_ip_addrs(|addrs| {
        if let Err(e) = addrs.push(IpCidr::new(IpAddress::v4(0, 0, 0, 1), 0)) {
            warn!("Failed to add IPv4 address: {:?}", e);
        }
        if let Err(e) = addrs.push(IpCidr::new(IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 1), 0)) {
            warn!("Failed to add IPv6 address: {:?}", e);
        }
    });

    add_default_routes(&mut iface);
    iface.set_any_ip(true);
    iface
}

fn add_default_routes(iface: &mut Interface) {
    if let Err(e) = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1))
    {
        warn!("Failed to add IPv4 route: {:?}", e);
    }
    if let Err(e) = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1))
    {
        warn!("Failed to add IPv6 route: {:?}", e);
    }
}

fn flush_udp_responses(
    device: &DirectDevice<impl PacketIo>,
    udp_response_rx: Option<&mut Receiver<PacketBuffer>>,
) -> io::Result<usize> {
    let mut responses_written = 0;
    if let Some(udp_rx) = udp_response_rx {
        for _ in 0..MAX_PACKET_BATCH {
            let Ok(pkt) = udp_rx.try_recv() else { break };
            responses_written += 1;
            device.write_packet(&pkt)?;
        }
    }
    Ok(responses_written)
}
