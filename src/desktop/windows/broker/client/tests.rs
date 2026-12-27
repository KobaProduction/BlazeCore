use super::*;
use crate::{
    config::ResolvedConfig,
    desktop::windows::{
        WindowsTunDevice,
        tests::{SERVICE_TARGET, service_configs},
    },
    ip_stack::{
        driver::PacketStack,
        udp_packet::{build_udp_packet, parse_udp_packet},
    },
    resolver::NativeResolver,
    resources::PacketResourceLimits,
    tun::TunTask,
};
use std::net::SocketAddr;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{
        TcpListener, UdpSocket,
        windows::named_pipe::{NamedPipeServer, ServerOptions},
    },
    time::timeout,
};

const TEST_LIMIT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn service_device_forwards_udp_through_tun_and_stops_after_disconnect() -> anyhow::Result<()>
{
    let echo = UdpSocket::bind("127.0.0.1:0").await?;
    let (_client, server, relay) = start_pipe_tun("udp", echo.local_addr()?).await?;
    timeout(TEST_LIMIT, forward_udp(server, echo)).await??;
    expect_pipe_disconnect(relay).await
}

#[tokio::test]
async fn service_device_forwards_tcp_half_close_through_tun() -> anyhow::Result<()> {
    let echo = TcpListener::bind("127.0.0.1:0").await?;
    let (_client, server, relay) = start_pipe_tun("tcp", echo.local_addr()?).await?;
    timeout(TEST_LIMIT, forward_tcp(server, echo)).await??;
    expect_pipe_disconnect(relay).await
}

async fn start_pipe_tun(
    label: &str,
    echo: SocketAddr,
) -> anyhow::Result<(Client, NamedPipeServer, TunTask)> {
    let resources = crate::resources::test_support::new_scope(Default::default());
    let configs = service_configs(echo)?;
    let config = crate::config::compile_configs(configs)
        .await?
        .configs
        .remove(0);
    let ResolvedConfig::TunServer(tun) = config else {
        anyhow::bail!("expected a managed TUN profile");
    };
    let (client, server) = connect_stack(label, tun.mtu).await?;
    let device = WindowsTunDevice::Service(client.device());
    let start = device.start(tun, Arc::new(NativeResolver::new()), &resources);
    let relay = timeout(TEST_LIMIT, start).await??;
    Ok((client, server, relay))
}
async fn connect_stack(label: &str, mtu: u16) -> io::Result<(Client, NamedPipeServer)> {
    let name = format!(
        r"\\.\pipe\BlazeCore.Tun.StackTest.{label}.{}",
        std::process::id()
    );
    let server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&name)?;
    let pipe = pipe::open_when_idle(&name).await?;
    let client = Client::with_pipe(wire::framed(pipe), NonZeroU32::MIN, mtu)?;
    Ok((client, server))
}

async fn expect_pipe_disconnect(relay: TunTask) -> anyhow::Result<()> {
    let error = timeout(TEST_LIMIT, relay.wait()).await??.unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    Ok(())
}

async fn forward_tcp(server: NamedPipeServer, echo: TcpListener) -> io::Result<()> {
    server.connect().await?;
    let mut stack = test_stack()?;
    let client = stack.handle.clone();
    let exchange = async {
        let target = SocketAddr::from((SERVICE_TARGET, 40001));
        let mut app = client.connect(target).await?;
        app.write_all(b"request").await?;
        app.shutdown().await?;
        let mut reply = Vec::new();
        app.read_to_end(&mut reply).await?;
        assert_eq!(reply, b"reply after FIN");
        Ok(())
    };
    let upstream = reply_after_fin(echo);
    tokio::select! {
        _result = async { tokio::try_join!(exchange, upstream).map(|_| ()) } => _result,
        _result = relay_tcp_packets(&mut stack, wire::framed(server)) => _result,
    }
}
fn test_stack() -> io::Result<PacketStack> {
    PacketStack::new(
        vec!["192.0.2.201".parse().unwrap()],
        1500,
        false,
        PacketResourceLimits::default(),
    )
}
async fn reply_after_fin(echo: TcpListener) -> io::Result<()> {
    let (mut stream, _) = echo.accept().await?;
    let mut request = Vec::new();
    stream.read_to_end(&mut request).await?;
    assert_eq!(request, b"request");
    stream.write_all(b"reply after FIN").await?;
    stream.shutdown().await
}

async fn relay_tcp_packets(
    stack: &mut PacketStack,
    mut pipe: wire::Transport<NamedPipeServer>,
) -> io::Result<()> {
    let mut output = stack.output.take().expect("packet output");
    loop {
        tokio::select! {
            _packet = output.recv() => {
                let packet = _packet.ok_or(io::ErrorKind::BrokenPipe)?;
                wire::send(&mut pipe, wire::PACKET, &packet).await?;
            }
            _frame = wire::read(&mut pipe) => {
                let (kind, packet) = wire::parse(_frame?)?;
                if kind != wire::PACKET {
                    return Err(wire::invalid("expected TCP packet frame"));
                }
                let packet = PacketBuffer::copy_from_slice(&packet);
                stack.input.send(packet).await.map_err(|_| io::ErrorKind::BrokenPipe)?;
                stack.handle.wake.notify();
            }
        }
    }
}

async fn forward_udp(server: NamedPipeServer, echo: UdpSocket) -> anyhow::Result<()> {
    server.connect().await?;
    let mut pipe = wire::framed(server);
    let source = "192.0.2.201:40000".parse()?;
    let destination = SocketAddr::from((SERVICE_TARGET, 40001));
    let request = build_udp_packet(b"request", source, destination)?;
    wire::send(&mut pipe, wire::PACKET, &request).await?;

    let mut payload = [0; 64];
    let (length, sender) = echo.recv_from(&mut payload).await?;
    assert_eq!(&payload[..length], b"request");
    echo.send_to(b"reply", sender).await?;

    let (kind, packet) = wire::parse(wire::read(&mut pipe).await?)?;
    assert_eq!(kind, wire::PACKET);
    let (payload, actual_source, actual_destination) =
        parse_udp_packet(PacketBuffer::copy_from_slice(&packet)).expect("valid TUN UDP reply");
    assert_eq!(&*payload, b"reply");
    assert_eq!((actual_source, actual_destination), (destination, source));
    Ok(())
}

#[tokio::test]
async fn pipe_relays_commands_and_packets_and_signals_disconnect() {
    let (server, pipe) = test_pipe().await;
    let mut packet = [0; 20];
    packet[0] = 0x45;
    let runtime = tokio::spawn(echo_service(server, packet));
    let client = Client::with_pipe(wire::framed(pipe), NonZeroU32::MIN, 1400).unwrap();
    let device = client.device();
    client.activate().await.unwrap();
    device.send_ip(&packet).unwrap();
    let (mut device, ready) = expect_packet(device, packet).await;
    client.deactivate().await.unwrap();
    runtime.await.unwrap().unwrap();
    tokio::task::spawn_blocking(move || {
        assert!(device.wait(&ready, Some(Duration::from_secs(3))).unwrap());
        assert_eq!(
            device.receive().unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    })
    .await
    .unwrap();
}
async fn test_pipe() -> (NamedPipeServer, NamedPipeClient) {
    let name = format!(r"\\.\pipe\BlazeCore.Tun.Test.{}", std::process::id());
    let server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&name)
        .unwrap();
    let pipe = pipe::open_when_idle(&name).await.unwrap();
    service::verify_peer(&pipe, std::process::id()).unwrap();
    assert_eq!(
        service::verify_peer(&pipe, 0).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied,
    );
    (server, pipe)
}
async fn expect_packet(mut device: Device, packet: [u8; 20]) -> (Device, WakeReceiver) {
    let (_, ready) = Wake::new().unwrap();
    tokio::task::spawn_blocking(move || {
        assert!(device.wait(&ready, Some(Duration::from_secs(3))).unwrap());
        assert_eq!(&*device.receive().unwrap().unwrap(), &packet);
        assert!(device.receive().unwrap().is_none());
        (device, ready)
    })
    .await
    .unwrap()
}

async fn echo_service(
    server: tokio::net::windows::named_pipe::NamedPipeServer,
    packet: [u8; 20],
) -> io::Result<()> {
    server.connect().await?;
    let mut pipe = wire::framed(server);
    for expected in [wire::ACTIVATE, wire::PACKET, wire::DEACTIVATE] {
        let (frame, bytes) = wire::parse(wire::read(&mut pipe).await?)?;
        assert_eq!(frame, expected);
        if frame == wire::PACKET {
            assert_eq!(bytes.as_ref(), &packet);
            wire::send(&mut pipe, wire::PACKET, &packet).await?;
        } else {
            assert!(bytes.is_empty());
            wire::send(&mut pipe, wire::OK, &[]).await?;
        }
    }
    Ok(())
}
