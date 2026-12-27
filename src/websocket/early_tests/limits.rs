use super::*;
pub(super) async fn block() {
    for size in [MAX_HTTP, MAX_HTTP + 1] {
        let bytes = padded_block(size);
        let (mut peer, server) = tokio::io::duplex(65536);
        peer.write_all(&bytes).await.unwrap();
        let mut server: Box<dyn AsyncStream> = Box::new(server);
        let result = ParsedHttpData::parse(&mut server).await;
        if size == MAX_HTTP {
            assert!(result.is_ok());
        } else {
            assert_eq!(
                result.err().unwrap().to_string(),
                "http header block is too long"
            );
        }
    }
}
fn padded_block(size: usize) -> Vec<u8> {
    let mut extra = format!("X-Pad: {}\r\n", "x".repeat(3991)).repeat(8);
    let remaining = size - request("/ws", &extra).len();
    extra.push_str(&format!(
        "X-Rest: {}\r\n",
        "x".repeat(remaining - "X-Rest: \r\n".len())
    ));
    let bytes = request("/ws", &extra);
    assert_eq!(bytes.len(), size);
    bytes
}
pub(super) async fn lines() {
    for header_line in [false, true] {
        for length in [MAX_LINE - 1, MAX_LINE] {
            check_line(header_line, length).await;
        }
    }
    for count in [MAX_HTTP_LINES - 1, MAX_HTTP_LINES] {
        check_line_count(count).await;
    }
}
async fn check_line_count(count: usize) {
    let bytes = request("/ws", &"X-Pad: x\r\n".repeat(count - 6));
    let (mut peer, server) = tokio::io::duplex(8192);
    peer.write_all(&bytes).await.unwrap();
    let mut server: Box<dyn AsyncStream> = Box::new(server);
    let result = ParsedHttpData::parse(&mut server).await;
    if count < MAX_HTTP_LINES {
        assert!(result.is_ok());
    } else {
        assert_eq!(
            result.err().unwrap().to_string(),
            "http request is too long"
        );
    }
}
async fn check_line(header_line: bool, length: usize) {
    let bytes = long_line(header_line, length);
    let (mut peer, server) = tokio::io::duplex(8192);
    peer.write_all(&bytes).await.unwrap();
    let mut server: Box<dyn AsyncStream> = Box::new(server);
    let result = ParsedHttpData::parse(&mut server).await;
    if length < MAX_LINE {
        assert!(result.is_ok(), "header_line={header_line}, length={length}");
    } else {
        assert_eq!(
            result.err().unwrap().to_string(),
            "http request line is too long"
        );
    }
}
fn long_line(header_line: bool, length: usize) -> Vec<u8> {
    let bytes = if header_line {
        request("/ws", &format!("X-Pad: {}\r\n", "x".repeat(length - 7)))
    } else {
        request(&format!("/{}", "x".repeat(length - 14)), "")
    };
    assert_eq!(
        bytes
            .split(|b| *b == b'\n')
            .map(|line| line.len().saturating_sub(1))
            .max(),
        Some(length)
    );
    bytes
}
