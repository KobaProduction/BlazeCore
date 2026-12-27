use super::*;

pub(super) async fn serve_asymmetric(
    primary: tokio::net::UdpSocket,
    response: tokio::net::UdpSocket,
    primary_address: std::net::SocketAddr,
    response_address: std::net::SocketAddr,
    suffix: Vec<u8>,
) {
    let mut buffer = vec![0; 65_536];
    loop {
        let Some(client) = forward(&primary, response_address, &mut buffer).await else {
            break;
        };
        let Some(length) = receive_forwarded(&response, primary_address, &mut buffer).await else {
            break;
        };

        let mut reply = Vec::with_capacity(length + suffix.len());
        reply.extend_from_slice(&buffer[..length]);
        reply.extend_from_slice(&suffix);
        if let Err(error) = response.send_to(&reply, client).await {
            eprintln!("[TEST_SERVER] asymmetric UDP response failed: {error}");
            break;
        }
    }
}

pub(super) async fn forward(
    primary: &UdpSocket,
    response_address: SocketAddr,
    buffer: &mut [u8],
) -> Option<SocketAddr> {
    let (length, client) = match primary.recv_from(buffer).await {
        Ok(packet) => packet,
        Err(error) => {
            eprintln!("[TEST_SERVER] primary UDP receive failed: {error}");
            return None;
        }
    };
    if let Err(error) = primary.send_to(&buffer[..length], response_address).await {
        eprintln!("[TEST_SERVER] UDP forwarding failed: {error}");
        return None;
    }
    Some(client)
}

pub(super) async fn receive_forwarded(
    response: &UdpSocket,
    primary_address: SocketAddr,
    buffer: &mut [u8],
) -> Option<usize> {
    let (length, forwarder) = match response.recv_from(buffer).await {
        Ok(packet) => packet,
        Err(error) => {
            eprintln!("[TEST_SERVER] response UDP receive failed: {error}");
            return None;
        }
    };
    if forwarder != primary_address {
        eprintln!("[TEST_SERVER] unexpected UDP forwarder {forwarder}");
        return None;
    }
    Some(length)
}
