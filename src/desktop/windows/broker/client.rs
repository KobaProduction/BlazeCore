use bytes::{Bytes, BytesMut};
use futures::{Sink, Stream, StreamExt};
use parking_lot::Mutex;
use std::{
    io,
    num::{NonZeroU16, NonZeroU32},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::windows::named_pipe::NamedPipeClient,
    sync::{mpsc, oneshot},
};
use tokio_util::task::AbortOnDropHandle;

use crate::ip_stack::{
    packet::PacketBuffer,
    packet_io::PacketIo,
    wake::{Wake, WakeReceiver},
};

use super::{
    super::spec::Spec,
    pipe,
    protocol::{self as wire, Open},
    service,
};

type Reply = oneshot::Sender<io::Result<()>>;

pub(in crate::desktop::windows) struct Client {
    index: NonZeroU32,
    device: Device,
    commands: mpsc::Sender<(u8, Reply)>,
    _task: AbortOnDropHandle<()>,
}

type DeviceChannels = (Device, Incoming, mpsc::Receiver<PacketBuffer>);

impl Client {
    pub(in crate::desktop::windows) async fn connect(spec: &Spec) -> io::Result<Option<Self>> {
        let Some(pid) = tokio::task::spawn_blocking(service::running_pid).await?? else {
            return Ok(None);
        };
        let pipe = pipe::open_when_idle(pipe::NAME).await?;
        service::verify_peer(&pipe, pid)?;
        let mut pipe = wire::framed(pipe);
        let open = serde_json::to_vec(&Open::from(spec)).map_err(io::Error::other)?;
        wire::send(&mut pipe, wire::OPEN, &open).await?;
        let index = wire::timeout(wire::CONTROL_TIMEOUT, read_index(&mut pipe)).await?;
        Self::with_pipe(pipe, index, spec.device.mtu()).map(Some)
    }

    fn with_pipe(
        pipe: wire::Transport<NamedPipeClient>,
        index: NonZeroU32,
        mtu: u16,
    ) -> io::Result<Self> {
        let (commands, command_rx) = mpsc::channel(1);
        let (device, incoming, outgoing) = Self::device_channels(mtu)?;
        let task = tokio::spawn(async move {
            if let Err(error) = exchange(pipe, incoming, outgoing, command_rx, mtu).await {
                log::debug!("Windows TUN service connection ended: {error}");
            }
        });
        Ok(Self {
            index,
            device,
            commands,
            _task: AbortOnDropHandle::new(task),
        })
    }

    fn device_channels(mtu: u16) -> io::Result<DeviceChannels> {
        let (sender, input) = mpsc::channel(64);
        let (output, outgoing) = mpsc::channel(64);
        let (wake, ready) = Wake::new()?;
        let device = Device {
            mtu,
            input: Arc::new(Mutex::new(Input {
                packets: input,
                event: ready,
            })),
            output,
            wake: wake.clone(),
        };
        let incoming = Incoming {
            sender: Some(sender),
            wake,
        };
        Ok((device, incoming, outgoing))
    }

    pub(in crate::desktop::windows) fn index(&self) -> NonZeroU32 {
        self.index
    }

    pub(in crate::desktop::windows) fn device(&self) -> Device {
        self.device.clone()
    }

    async fn command(&self, kind: u8) -> io::Result<()> {
        let (reply, result) = oneshot::channel();
        wire::timeout(wire::CONTROL_TIMEOUT, async {
            self.commands
                .send((kind, reply))
                .await
                .map_err(|_| io::ErrorKind::BrokenPipe)?;
            result.await.map_err(|_| io::ErrorKind::BrokenPipe)?
        })
        .await
    }

    pub(in crate::desktop::windows) async fn activate(&self) -> io::Result<()> {
        self.command(wire::ACTIVATE).await
    }

    pub(in crate::desktop::windows) async fn verify(&self) -> io::Result<()> {
        self.command(wire::VERIFY).await
    }

    pub(in crate::desktop::windows) async fn deactivate(&self) -> io::Result<()> {
        self.command(wire::DEACTIVATE).await
    }
}

async fn read_index(pipe: &mut wire::Transport<NamedPipeClient>) -> io::Result<NonZeroU32> {
    let (kind, payload) = wire::parse(wire::read(pipe).await?)?;
    let bytes = payload
        .as_ref()
        .try_into()
        .map_err(|_| wire::invalid("Invalid capture interface index"))?;
    if kind != wire::OPENED {
        return Err(wire::invalid(
            "Windows TUN service did not return an adapter",
        ));
    }
    NonZeroU32::new(u32::from_le_bytes(bytes))
        .ok_or_else(|| wire::invalid("Windows capture interface index is zero"))
}

async fn exchange(
    pipe: wire::Transport<NamedPipeClient>,
    incoming: Incoming,
    mut outgoing: mpsc::Receiver<PacketBuffer>,
    mut commands: mpsc::Receiver<(u8, Reply)>,
    mtu: u16,
) -> io::Result<()> {
    let (mut output, mut input) = pipe.split();
    let (control, mut requests) = mpsc::channel(1);
    tokio::select! {
        _result = receive(&mut input, incoming, &mut commands, control, mtu) => _result,
        _result = transmit(&mut output, &mut requests, &mut outgoing) => _result,
    }
}

async fn receive(
    input: &mut (impl Stream<Item = io::Result<BytesMut>> + Unpin),
    incoming: Incoming,
    commands: &mut mpsc::Receiver<(u8, Reply)>,
    control: mpsc::Sender<u8>,
    mtu: u16,
) -> io::Result<()> {
    let mut pending = None;
    loop {
        tokio::select! {
            biased;
            _command = commands.recv(), if pending.is_none() => {
                let Some((kind, reply)) = _command else { return Ok(()) };
                pending = Some(reply);
                control.send(kind).await.map_err(|_| io::ErrorKind::BrokenPipe)?;
            }
            _frame = wire::read(input) => receive_frame(_frame?, &incoming, &mut pending, mtu)?,
        }
    }
}

async fn transmit(
    output: &mut (impl Sink<Bytes, Error = io::Error> + Unpin),
    requests: &mut mpsc::Receiver<u8>,
    packets: &mut mpsc::Receiver<PacketBuffer>,
) -> io::Result<()> {
    loop {
        tokio::select! {
            biased;
            _request = requests.recv() => {
                let Some(kind) = _request else { return Ok(()) };
                wire::send(output, kind, &[]).await?;
            }
            _packet = packets.recv() => {
                let Some(packet) = _packet else { return Ok(()) };
                wire::send(output, wire::PACKET, &packet).await?;
            }
        }
    }
}

fn receive_frame(
    frame: BytesMut,
    incoming: &Incoming,
    pending: &mut Option<Reply>,
    mtu: u16,
) -> io::Result<()> {
    let (kind, payload) = wire::parse(frame)?;
    match kind {
        wire::PACKET if wire::valid_packet(&payload, mtu) => incoming.packet(&payload),
        wire::OK if payload.is_empty() => complete(pending, Ok(())),
        _ => Err(wire::invalid("Invalid TUN service response")),
    }
}

fn complete(pending: &mut Option<Reply>, result: io::Result<()>) -> io::Result<()> {
    let sender = pending
        .take()
        .ok_or_else(|| wire::invalid("Unsolicited TUN service reply"))?;
    let _ = sender.send(result);
    Ok(())
}

struct Incoming {
    sender: Option<mpsc::Sender<PacketBuffer>>,
    wake: Wake,
}

impl Incoming {
    fn packet(&self, packet: &[u8]) -> io::Result<()> {
        let sender = self.sender.as_ref().unwrap();
        match sender.try_reserve() {
            Ok(permit) => {
                permit.send(PacketBuffer::copy_from_slice(packet));
                self.wake.notify();
            }
            Err(mpsc::error::TrySendError::Full(())) => {}
            Err(mpsc::error::TrySendError::Closed(())) => {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        }
        Ok(())
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        self.sender.take();
        self.wake.notify();
    }
}

struct Input {
    packets: mpsc::Receiver<PacketBuffer>,
    event: WakeReceiver,
}

#[derive(Clone)]
pub(crate) struct Device {
    mtu: u16,
    input: Arc<Mutex<Input>>,
    output: mpsc::Sender<PacketBuffer>,
    wake: Wake,
}

impl Device {
    fn send(&self, packet: &[u8]) -> io::Result<bool> {
        if !wire::valid_packet(packet, self.mtu) {
            return Ok(false);
        }
        match self.output.try_reserve() {
            Ok(permit) => {
                permit.send(PacketBuffer::copy_from_slice(packet));
                Ok(true)
            }
            Err(mpsc::error::TrySendError::Full(())) => Ok(false),
            Err(mpsc::error::TrySendError::Closed(())) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
}

impl PacketIo for Device {
    fn receive(&mut self) -> io::Result<Option<PacketBuffer>> {
        let mut input = self.input.lock();
        let result = match input.packets.try_recv() {
            Err(mpsc::error::TryRecvError::Empty) => {
                // Recheck after clearing the event to catch a concurrent enqueue.
                input.event.drain()?;
                input.packets.try_recv()
            }
            result => result,
        };
        match result {
            Ok(packet) => Ok(Some(packet)),
            Err(mpsc::error::TryRecvError::Empty) => Ok(None),
            Err(mpsc::error::TryRecvError::Disconnected) => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }

    fn send_ip(&self, packet: &[u8]) -> io::Result<()> {
        self.send(packet).map(|_| ())
    }

    fn send_stack(&self, packet: &mut [u8], _segment_size: Option<NonZeroU16>) -> io::Result<bool> {
        self.send(packet)
    }

    fn max_ipv4_tcp_segmented_packet(&self) -> Option<usize> {
        None
    }

    fn wait(&self, wake: &WakeReceiver, delay: Option<Duration>) -> io::Result<bool> {
        // The stack can end a batch while the queue still holds packets.
        if !self.input.lock().packets.is_empty() {
            return Ok(true);
        }
        wake.wait_with(self.wake.as_handle(), delay)
    }
}
#[cfg(test)]
mod tests;
