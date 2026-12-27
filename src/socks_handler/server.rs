use super::udp::{setup_udp_associate, setup_uot};
use super::*;

pub(super) async fn send_rejection(
    stream: &mut Box<dyn AsyncStream>,
    response: &[u8],
) -> std::io::Result<()> {
    stream.write_all(response).await?;
    stream.flush().await
}

/// Core SOCKS5 server setup logic.
/// Can be called from SocksTcpServerHandler or MixedTcpServerHandler.
///
/// Takes ownership of `server_stream` and returns it in the result.
///
/// # Arguments
/// * `auth_info` - Optional username/password for authentication
/// * `udp_bind_ip` - If Some, UDP is enabled and this is the IP to bind UDP sockets on
/// * `routing` - Proxy selector for outbound connections (only cloned if UDP request)
/// * `resolver` - DNS resolver (only cloned if UDP request)
/// * `server_stream` - The client stream.
/// * `stream_reader` - Buffered input already received from the client.
pub async fn setup_socks_server_stream_inner(
    auth_info: Option<&(String, String)>,
    udp_bind_ip: Option<IpAddr>,
    routing: &SocksRouting,
    resolver: &Arc<dyn Resolver>,
    mut server_stream: Box<dyn AsyncStream>,
    mut stream_reader: StreamReader,
) -> std::io::Result<TcpServerSetupResult> {
    negotiate_socks_method(&mut server_stream, &mut stream_reader, auth_info.is_some()).await?;
    if let Some((username, password)) = auth_info {
        authenticate_socks_user(&mut server_stream, &mut stream_reader, username, password).await?;
    }
    let (command, reserved) = read_socks_command(&mut server_stream, &mut stream_reader).await?;
    if command == CMD_UDP_ASSOCIATE {
        return setup_udp_associate(
            udp_bind_ip,
            routing,
            resolver,
            server_stream,
            &mut stream_reader,
        )
        .await;
    }
    validate_connect_command(command, reserved, &mut server_stream).await?;
    setup_connect(server_stream, stream_reader, routing, udp_bind_ip).await
}

async fn setup_connect(
    mut server_stream: Box<dyn AsyncStream>,
    mut stream_reader: StreamReader,
    routing: &SocksRouting,
    udp_bind_ip: Option<IpAddr>,
) -> io::Result<TcpServerSetupResult> {
    let location = read_location(&mut server_stream, &mut stream_reader).await?;
    if let Address::Hostname(host) = location.address()
        && (host == UOT_V1_MAGIC_ADDRESS || host == UOT_V2_MAGIC_ADDRESS)
    {
        return setup_uot(
            host.as_str(),
            udp_bind_ip,
            routing,
            server_stream,
            stream_reader,
        )
        .await;
    }
    Ok(forward(location, server_stream, stream_reader, routing))
}

fn forward(
    location: NetLocation,
    server_stream: Box<dyn AsyncStream>,
    stream_reader: StreamReader,
    routing: &SocksRouting,
) -> TcpServerSetupResult {
    TcpServerSetupResult::TcpForward {
        remote_location: location,
        stream: server_stream,
        need_initial_flush: true,
        connection_success_response: Some(connect_success_response().to_vec().into_boxed_slice()),
        connection_failure_response: Some(connect_failure_response),
        initial_remote_data: stream_reader.unparsed_data_owned(),
        ingress: routing.tcp().with_bound_reply(connect_bound_response),
    }
}

async fn negotiate_socks_method(
    server_stream: &mut Box<dyn AsyncStream>,
    stream_reader: &mut StreamReader,
    authenticate: bool,
) -> std::io::Result<()> {
    let method_len = method_count(server_stream, stream_reader).await?;
    let methods = stream_reader.read_slice(server_stream, method_len).await?;

    let supported_method = method_for(authenticate);

    if !methods.contains(&supported_method) {
        send_rejection(server_stream, &[VER_SOCKS5, METHOD_INVALID]).await?;
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Supported SOCKS method not found",
        ));
    }

    write_all(server_stream, &[VER_SOCKS5, supported_method]).await?;
    // Clients may wait for each reply before sending more, so replies cannot wait for
    // the final flush.
    server_stream.flush().await
}

fn method_for(authenticate: bool) -> u8 {
    if authenticate {
        METHOD_USERNAME
    } else {
        METHOD_NONE
    }
}

async fn method_count(
    server_stream: &mut Box<dyn AsyncStream>,
    stream_reader: &mut StreamReader,
) -> io::Result<usize> {
    let socks_version = stream_reader.read_u8(server_stream).await?;
    if socks_version != VER_SOCKS5 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Unsupported SOCKS version: {socks_version}"),
        ));
    }

    let method_len = stream_reader.read_u8(server_stream).await? as usize;
    if method_len < 1 {
        send_rejection(server_stream, &[VER_SOCKS5, METHOD_INVALID]).await?;
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Invalid method length: {method_len}"),
        ));
    }
    Ok(method_len)
}
async fn authenticate_socks_user(
    server_stream: &mut Box<dyn AsyncStream>,
    stream_reader: &mut StreamReader,
    target_username: &str,
    target_password: &str,
) -> std::io::Result<()> {
    check_auth_version(server_stream, stream_reader).await?;
    let (username_bytes, password) = read_credentials(server_stream, stream_reader).await?;
    if !matches_credentials(&username_bytes, password, target_username, target_password) {
        send_rejection(server_stream, &[VER_AUTH, RESULT_FAILURE]).await?;
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "SOCKS authentication failed",
        ));
    }

    write_all(server_stream, &[VER_AUTH, RESULT_SUCCESS]).await?;
    server_stream.flush().await?;

    Ok(())
}

async fn read_credentials<'a>(
    server_stream: &mut Box<dyn AsyncStream>,
    stream_reader: &'a mut StreamReader,
) -> io::Result<(Vec<u8>, &'a [u8])> {
    let username_bytes = credential(
        server_stream,
        stream_reader,
        "Unsupported SOCKS username length",
    )
    .await?
    .to_vec();
    let password = credential(
        server_stream,
        stream_reader,
        "Unsupported SOCKS password length",
    )
    .await?;
    Ok((username_bytes, password))
}
async fn check_auth_version(
    server_stream: &mut Box<dyn AsyncStream>,
    stream_reader: &mut StreamReader,
) -> io::Result<()> {
    let auth_version = stream_reader.read_u8(server_stream).await?;
    if auth_version != VER_AUTH {
        send_rejection(server_stream, &[VER_AUTH, RESULT_FAILURE]).await?;
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Unsupported SOCKS auth version",
        ));
    }
    Ok(())
}
async fn credential<'a>(
    server_stream: &mut Box<dyn AsyncStream>,
    stream_reader: &'a mut StreamReader,
    error: &'static str,
) -> io::Result<&'a [u8]> {
    let length = stream_reader.read_u8(server_stream).await? as usize;
    if length == 0 {
        send_rejection(server_stream, &[VER_AUTH, RESULT_FAILURE]).await?;
        return Err(io::Error::new(io::ErrorKind::InvalidInput, error));
    }
    stream_reader.read_slice(server_stream, length).await
}
fn matches_credentials(
    username_bytes: &[u8],
    password: &[u8],
    target_username: &str,
    target_password: &str,
) -> bool {
    // Use constant-time comparison to prevent timing attacks.
    // Both username and password are compared together to avoid leaking
    // which one is incorrect.
    let username_match = target_username.as_bytes().ct_eq(username_bytes);
    let password_match = target_password.as_bytes().ct_eq(password);
    (username_match & password_match).unwrap_u8() == 1
}
async fn read_socks_command(
    server_stream: &mut Box<dyn AsyncStream>,
    stream_reader: &mut StreamReader,
) -> std::io::Result<(u8, u8)> {
    let connection_request = stream_reader.read_slice(server_stream, 3).await?;
    if connection_request[0] != VER_SOCKS5 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Invalid SOCKS version: {}", connection_request[0]),
        ));
    }

    Ok((connection_request[1], connection_request[2]))
}
async fn validate_connect_command(
    command: u8,
    reserved: u8,
    server_stream: &mut Box<dyn AsyncStream>,
) -> std::io::Result<()> {
    if command != CMD_CONNECT {
        send_rejection(
            server_stream,
            &build_error_response(REPLY_COMMAND_NOT_SUPPORTED),
        )
        .await?;
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("Invalid command code: {command}"),
        ));
    }

    if reserved != 0x0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "Invalid reserved bit",
        ));
    }

    Ok(())
}
pub(super) fn connect_success_response() -> &'static [u8] {
    static SUCCESS_RESPONSE: OnceLock<Box<[u8]>> = OnceLock::new();

    SUCCESS_RESPONSE.get_or_init(|| connect_bound_response((Ipv4Addr::LOCALHOST, 65535).into()))
}

fn connect_bound_response(bound: SocketAddr) -> Box<[u8]> {
    let mut response = vec![VER_SOCKS5, RESULT_SUCCESS, 0];
    let location = NetLocation::from_ip_addr(bound.ip(), bound.port());
    response.extend(write_location_to_vec(&location).expect("socket address is an IP address"));
    response.into_boxed_slice()
}
fn connect_failure_response(kind: std::io::ErrorKind) -> Vec<u8> {
    use std::io::ErrorKind;
    build_error_response(match kind {
        ErrorKind::PermissionDenied => 2,
        ErrorKind::NetworkUnreachable => 3,
        ErrorKind::HostUnreachable | ErrorKind::NotFound | ErrorKind::AddrNotAvailable => 4,
        ErrorKind::ConnectionRefused => 5,
        _ => REPLY_GENERAL_FAILURE,
    })
}
