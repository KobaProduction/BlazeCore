use super::test_io::H2Writes;
use super::*;
use crate::address::NetLocation;
use crate::async_stream::AsyncStream;
use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT};
use crate::socks_handler::SocksTcpClientHandler;
use crate::tcp::tcp_handler::TcpClientHandler;
use crate::uuid_util::parse_uuid;
use blazecore_test_support::port_helper::PortHelper;
use blazecore_test_support::test_fixture::{SingBoxCapability, start_singbox_server_with};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const TEST_UUID: &str = "a3482e88-686a-4a58-8126-99c9034e4b09";

async fn open_stream(
    socks_port: u16,
    destination: &NetLocation,
) -> io::Result<Box<dyn AsyncStream>> {
    let transport = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, socks_port)).await?;
    let result = SocksTcpClientHandler::new(None)?
        .setup_client_tcp_stream(Box::new(transport), destination.clone().into())
        .await?;
    assert!(result.early_data.is_none());
    Ok(result.client_stream)
}

async fn echo(stream: &mut Box<dyn AsyncStream>, payload: &[u8]) -> io::Result<()> {
    stream.write_all(payload).await?;
    stream.flush().await?;
    let mut response = vec![0; payload.len()];
    stream.read_exact(&mut response).await?;
    assert_eq!(response, payload);
    Ok(())
}

async fn finish(stream: &mut Box<dyn AsyncStream>) -> io::Result<()> {
    stream.shutdown().await?;
    assert_eq!(stream.read(&mut [0]).await?, 0);
    Ok(())
}

// The endpoint uses BlazeCore' mux codecs and stream handling but owns the h2 driver
// so it can request graceful retirement without a production test hook.
struct Carrier {
    id: usize,
    destination: NetLocation,
    streams: mpsc::Sender<usize>,
    retire: Option<oneshot::Receiver<()>>,
    writes: H2Writes,
}
struct Active {
    resources: Arc<ResourceScope>,
    slots: Arc<crate::resources::Budget>,
    inbound_tx: mpsc::Sender<InboundStream>,
    tasks: JoinSet<io::Result<()>>,
}
impl Carrier {
    async fn serve(mut self, mut transport: TcpStream) -> io::Result<()> {
        let resources = crate::resources::test_support::new_scope(Default::default());
        assert_carrier_handshake(&mut transport).await?;
        let mut connection =
            h2::server::handshake(self.writes.wrap(H2MuxPaddingStream::new(transport)))
                .await
                .map_err(io::Error::other)?;
        let (inbound_tx, mut inbound_rx) = mpsc::channel(8);
        let slots = Arc::new(crate::resources::Budget::new(None));
        let mut active = Active {
            resources,
            slots,
            inbound_tx,
            tasks: JoinSet::new(),
        };
        self.run(&mut connection, &mut inbound_rx, &mut active)
            .await?;
        drain_carrier_tasks(active.tasks).await
    }
    async fn run<IO: tokio::io::AsyncRead + AsyncWrite + Unpin>(
        &mut self,
        connection: &mut h2::server::Connection<IO, Bytes>,
        inbound_rx: &mut mpsc::Receiver<InboundStream>,
        active: &mut Active,
    ) -> io::Result<()> {
        let mut retiring = false;
        loop {
            tokio::select! {
                        _command=async{self.retire.as_mut().unwrap().await},if self.retire.is_some()=>{
                        _command.map_err(io::Error::other)?;
                        self.retire=None;
                                        retiring = true;
                                        connection.graceful_shutdown();
                                    }
                                    _request = connection.accept() => {
                                        let Some((request, respond)) = carrier_request(_request, retiring)? else {
            return Ok(());
                                        };
                        active.spawn(request,respond);}
                        _inbound=inbound_rx.recv()=>self.echo(_inbound.unwrap(),active).await?,
                        _result=active.tasks.join_next(),if !active.tasks.is_empty()=>{_result.unwrap().map_err(io::Error::other)??;}
                        }
        }
    }
    async fn echo(&self, inbound: InboundStream, active: &mut Active) -> io::Result<()> {
        assert_eq!(inbound.request.destination, self.destination);
        assert!(!inbound.request.is_udp());
        self.streams.send(self.id).await.map_err(io::Error::other)?;
        active.tasks.spawn(echo_inbound(inbound));
        Ok(())
    }
}
impl Active {
    fn spawn(
        &mut self,
        request: http::Request<h2::RecvStream>,
        respond: h2::server::SendResponse<Bytes>,
    ) {
        let inbound_tx = self.inbound_tx.clone();
        let slots = self.slots.clone();
        let resources = self.resources.clone();
        self.tasks.spawn(async move {
            H2MuxServerSession::handle_stream(request, respond, inbound_tx, slots, &resources).await
        });
    }
}

async fn assert_carrier_handshake(transport: &mut TcpStream) -> io::Result<()> {
    let hostname = MUX_DESTINATION_HOST.as_bytes();
    let mut expected = vec![0];
    expected.extend_from_slice(&parse_uuid(TEST_UUID).unwrap());
    expected.extend_from_slice(&[0, 1]);
    expected.extend_from_slice(&MUX_DESTINATION_PORT.to_be_bytes());
    expected.extend_from_slice(&[2, hostname.len() as u8]);
    expected.extend_from_slice(hostname);
    let mut header = vec![0; expected.len()];
    transport.read_exact(&mut header).await?;
    assert_eq!(header, expected);
    transport.write_all(&[0, 0]).await?;
    assert_eq!(
        SessionRequest::decode(transport).await?,
        SessionRequest::new(MuxProtocol::H2Mux, true)
    );
    Ok(())
}

async fn drain_carrier_tasks(mut tasks: JoinSet<io::Result<()>>) -> io::Result<()> {
    while let Some(result) = tasks.join_next().await {
        result.map_err(io::Error::other)??;
    }
    Ok(())
}

fn carrier_request<T>(
    incoming: Option<Result<T, h2::Error>>,
    retiring: bool,
) -> io::Result<Option<T>> {
    match incoming.transpose() {
        // sing-mux closes on the first GOAWAY without draining the
        // following PING, which can reset TCP on the server side.
        Err(error)
            if retiring
                && error.get_io().is_some_and(|error| {
                    matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
                    )
                }) =>
        {
            Ok(None)
        }
        result => result.map_err(io::Error::other),
    }
}

async fn echo_inbound(mut inbound: InboundStream) -> io::Result<()> {
    let mut data = [0; 8192];
    loop {
        let length = inbound.stream.read(&mut data).await?;
        if length == 0 {
            return inbound.stream.shutdown().await;
        }
        inbound.stream.write_all(&data[..length]).await?;
        inbound.stream.flush().await?;
    }
}

#[tokio::test]
async fn sing_box_padded_goaway_replaces_and_reuses_carrier()
-> Result<(), Box<dyn std::error::Error>> {
    timeout(Duration::from_secs(30), async {
        let listener = TcpListener::bind("0.0.0.0:0").await?;
        let carrier_port = listener.local_addr()?.port();
        let mut ports = PortHelper::new();
        let (_, socks_port) = ports.get_localhost_listener_port();
        let destination = NetLocation::from_str("echo.test:1234", None)?;
        let config = config(socks_port, carrier_port);
        let (_singbox, _config) =
            start_singbox_server_with(&config.to_string(), SingBoxCapability::Standard, &[])?;
        ports.wait_for_all_ports().await?;

        exercise(listener, destination, socks_port).await?;
        Ok(())
    })
    .await?
}
fn config(socks_port: u16, carrier_port: u16) -> serde_json::Value {
    serde_json::json!({
        "log": {"level": "warn"},
        "inbounds": [{"type": "socks", "listen": "0.0.0.0", "listen_port": socks_port}],
        "outbounds": [{
            "type": "vless", "server": "127.0.0.1", "server_port": carrier_port,
            "uuid": TEST_UUID,
            "multiplex": {
                "enabled": true, "protocol": "h2mux", "max_connections": 1, "padding": true
            }
        }]
    })
}
struct Endpoint {
    destination: NetLocation,
    streams: mpsc::Sender<usize>,
    closed: mpsc::Sender<usize>,
    retire: Option<oneshot::Receiver<()>>,
    writes: H2Writes,
}
async fn exercise(
    listener: TcpListener,
    destination: NetLocation,
    socks_port: u16,
) -> io::Result<()> {
    let (retire_tx, retire_rx) = oneshot::channel();
    let (streams_tx, mut streams_rx) = mpsc::channel(8);
    let (closed_tx, mut closed_rx) = mpsc::channel(2);
    let writes = H2Writes::default();
    let endpoint = Endpoint::new(&destination, streams_tx, closed_tx, retire_rx, &writes);
    let mut server = JoinSet::<io::Result<()>>::new();
    server.spawn(endpoint.run(listener));
    let _original = retire_first(socks_port, &destination, &mut streams_rx, retire_tx).await?;
    check_closed(&mut closed_rx, &mut server, &writes).await;
    let _replacement = reuse(socks_port, &destination, &mut streams_rx).await?;
    assert!(server.try_join_next().is_none(), "endpoint failed");
    server.shutdown().await;
    Ok(())
}
async fn check_closed(
    closed_rx: &mut mpsc::Receiver<usize>,
    server: &mut JoinSet<io::Result<()>>,
    first_writes: &H2Writes,
) {
    let closed = closed_rx.recv().await;
    if closed.is_none() {
        panic!("endpoint failed: {:?}", server.join_next().await);
    }
    assert_eq!(closed, Some(0));
    first_writes.assert_graceful_goaway();
}
impl Endpoint {
    fn new(
        destination: &NetLocation,
        streams_tx: mpsc::Sender<usize>,
        closed_tx: mpsc::Sender<usize>,
        retire_rx: oneshot::Receiver<()>,
        first_writes: &H2Writes,
    ) -> Self {
        Self {
            destination: destination.clone(),
            streams: streams_tx,
            closed: closed_tx,
            retire: Some(retire_rx),
            writes: first_writes.clone(),
        }
    }
    async fn run(mut self, listener: TcpListener) -> io::Result<()> {
        let mut sessions = JoinSet::new();
        let mut carriers = 0;
        loop {
            tokio::select! {
                                _accepted = listener.accept() => {
                                    let (transport, _) = _accepted?;
                                    let id = carriers;
                                    carriers += 1;
                                    assert!(carriers <= 2, "unexpected third carrier");
            let carrier=self.carrier(id);
            sessions.spawn(async move{carrier.serve(transport).await?;Ok::<_,io::Error>(id)});
            }
                                _result = sessions.join_next(), if !sessions.is_empty() => {
                                    let id = _result.unwrap().map_err(io::Error::other)??;
                                    self.closed.send(id).await.map_err(io::Error::other)?;
                                }
                            }
        }
    }
    fn carrier(&mut self, id: usize) -> Carrier {
        let writes = if id == 0 {
            self.writes.clone()
        } else {
            H2Writes::default()
        };
        Carrier {
            id,
            writes,
            destination: self.destination.clone(),
            streams: self.streams.clone(),
            retire: self.retire.take(),
        }
    }
}
async fn retire_first(
    socks_port: u16,
    destination: &NetLocation,
    streams_rx: &mut mpsc::Receiver<usize>,
    retire_tx: oneshot::Sender<()>,
) -> io::Result<Box<dyn AsyncStream>> {
    let mut original = open_stream(socks_port, destination).await?;
    echo(&mut original, b"before GOAWAY").await?;
    assert_eq!(streams_rx.recv().await, Some(0));
    // sing-mux closes the entire carrier on GOAWAY, so completed work is
    // retired before checking recovery. Active-stream draining is tested
    // separately with an h2 peer that supports it.
    finish(&mut original).await?;
    retire_tx.send(()).unwrap();
    Ok(original)
}
async fn reuse(
    socks_port: u16,
    destination: &NetLocation,
    streams_rx: &mut mpsc::Receiver<usize>,
) -> io::Result<[Box<dyn AsyncStream>; 2]> {
    let mut replacement = open_stream(socks_port, destination).await?;
    echo(&mut replacement, b"replacement carrier").await?;
    assert_eq!(streams_rx.recv().await, Some(1));
    echo(
        &mut replacement,
        b"replacement survives old carrier closure",
    )
    .await?;
    let mut reused = open_stream(socks_port, destination).await?;
    echo(&mut reused, b"reuse replacement carrier").await?;
    assert_eq!(streams_rx.recv().await, Some(1));
    finish(&mut replacement).await?;
    finish(&mut reused).await?;
    Ok([replacement, reused])
}
