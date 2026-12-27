use super::*;
use std::sync::Mutex;
type Chunk = Result<Frame<Bytes>, Infallible>;
type StreamProgress = (usize, bool);
type VerifiedChunk = Option<(Chunk, StreamProgress)>;
type ResponseBody = BoxBody<Bytes, Infallible>;
type Reply = Result<Response<ResponseBody>, Infallible>;
type Incoming = Request<hyper::body::Incoming>;
/// Chunk size for streaming responses (64KB chunks)
const STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// Threshold above which responses are streamed instead of buffered (1MB)
const STREAM_THRESHOLD: usize = 1024 * 1024;

/// Enhanced HTTP request handler that supports GET and POST
///
/// GET endpoints:
/// - /bytes/N - Return N bytes of data (filled with 'X')
///   - For N > 1MB, response is streamed in chunks to avoid memory buffering
/// - /bytes_verified/N - Return N bytes of data + 32-byte SHA256 digest
///   - Used for integrity verification in streaming tests
///   - Total response size is N + 32 bytes
///
/// POST endpoints:
/// - /echo - Echo back the request body
/// - /sink - Accept data and return JSON with byte count
/// - /validate/N - Validate that all received bytes equal N
pub(super) async fn handle_request(req: Incoming) -> Reply {
    use hyper::Method;

    let method = req.method();
    let path = req.uri().path();

    eprintln!(
        "[TEST_SERVER] Received {} request for path: {}",
        method, path
    );

    match *method {
        Method::GET if path.starts_with("/bytes_verified/") => verified(path),
        Method::GET => plain(path),
        Method::POST if path == "/echo" => echo(req).await,
        Method::POST if path == "/sink" => sink(req).await,
        Method::POST if path.starts_with("/validate/") => validate(req).await,
        _ => unsupported(method, path),
    }
}

fn verified(path: &str) -> Reply {
    let data_size = path
        .strip_prefix("/bytes_verified/")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1024);

    let total_size = data_size + 32; // data + SHA256 digest
    eprintln!(
        "[TEST_SERVER] Streaming {} bytes + 32-byte SHA256 digest (total {})",
        data_size, total_size
    );
    let hasher = Arc::new(Mutex::new(Context::new(&SHA256)));
    let stream = futures::stream::unfold((0usize, false), move |state| {
        verified_chunk(hasher.clone(), data_size, state)
    });

    let body = StreamBody::new(stream);
    Ok(Response::builder()
        .header("Content-Length", total_size.to_string())
        .body(BodyExt::boxed(body))
        .unwrap())
}

fn plain(path: &str) -> Reply {
    let data_size = if path.starts_with("/bytes/") {
        path.strip_prefix("/bytes/")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(1024)
    } else {
        1024
    };

    if data_size > STREAM_THRESHOLD {
        streamed(data_size)
    } else {
        // Small responses: buffer in memory (original behavior)
        let data = vec![b'X'; data_size];
        Ok(Response::new(Full::new(Bytes::from(data)).boxed()))
    }
}

async fn echo(req: Incoming) -> Reply {
    let whole_body = match collect(req).await {
        Some(data) => data,
        None => return read_error(),
    };

    let received_len = whole_body.len();
    eprintln!("[TEST_SERVER] POST /echo received {} bytes", received_len);

    Ok(Response::new(Full::new(whole_body).boxed()))
}

async fn sink(req: Incoming) -> Reply {
    let whole_body = match collect(req).await {
        Some(data) => data,
        None => return read_error(),
    };

    let received_len = whole_body.len();
    eprintln!("[TEST_SERVER] POST /sink received {} bytes", received_len);

    let response_json = format!(r#"{{"received": {}, "status": "ok"}}"#, received_len);

    Ok(Response::builder()
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(response_json)).boxed())
        .unwrap())
}

async fn validate(req: Incoming) -> Reply {
    let path = req.uri().path();
    let expected_byte = path
        .strip_prefix("/validate/")
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(b'Y');

    let whole_body = match collect(req).await {
        Some(data) => data,
        None => return read_error(),
    };
    validation_response(whole_body, expected_byte)
}

fn validation_response(whole_body: Bytes, expected_byte: u8) -> Reply {
    let received_len = whole_body.len();
    let all_match = whole_body.iter().all(|&b| b == expected_byte);

    eprintln!(
        "[TEST_SERVER] POST /validate/{} received {} bytes, valid={}",
        expected_byte, received_len, all_match
    );

    let response_json = format!(
        r#"{{"received": {}, "valid": {}, "expected_byte": {}}}"#,
        received_len, all_match, expected_byte
    );

    Ok(Response::builder()
        .header("Content-Type", "application/json")
        .body(Full::new(Bytes::from(response_json)).boxed())
        .unwrap())
}

fn unsupported(method: &hyper::Method, path: &str) -> Reply {
    eprintln!("[TEST_SERVER] Unsupported {} request for {}", method, path);
    Ok(Response::builder()
        .status(405)
        .body(Full::new(Bytes::from("Method Not Allowed")).boxed())
        .unwrap())
}

async fn collect(req: Incoming) -> Option<Bytes> {
    match req.collect().await {
        Ok(collected) => Some(collected.to_bytes()),
        Err(e) => {
            eprintln!("[TEST_SERVER] Error reading body: {:?}", e);
            None
        }
    }
}
fn read_error() -> Reply {
    Ok(Response::builder()
        .status(500)
        .body(Full::new(Bytes::from("Error reading body")).boxed())
        .unwrap())
}

fn finish_digest(hasher: &Mutex<Context>) -> Vec<u8> {
    let digest = {
        let ctx = hasher.lock().unwrap();
        ctx.clone().finish()
    };
    let digest_bytes = digest.as_ref().to_vec();
    let hex: String = digest_bytes.iter().map(|b| format!("{:02x}", b)).collect();
    eprintln!("[TEST_SERVER] SHA256 digest: {}", hex);
    digest_bytes
}

async fn verified_chunk(
    hasher: Arc<Mutex<Context>>,
    data_size: usize,
    (sent, digest_sent): (usize, bool),
) -> VerifiedChunk {
    if digest_sent {
        return None;
    }
    if sent >= data_size {
        let digest = finish_digest(&hasher);
        return Some((Ok(Frame::data(Bytes::from(digest))), (sent, true)));
    }
    let chunk_size = STREAM_CHUNK_SIZE.min(data_size - sent);
    let chunk = vec![b'X'; chunk_size];
    hasher.lock().unwrap().update(&chunk);
    Some((
        Ok(Frame::data(Bytes::from(chunk))),
        (sent + chunk_size, false),
    ))
}

fn streamed(data_size: usize) -> Reply {
    // Stream large responses in chunks
    eprintln!(
        "[TEST_SERVER] Streaming {} bytes in {} chunks",
        data_size,
        data_size.div_ceil(STREAM_CHUNK_SIZE)
    );

    let stream = futures::stream::unfold(0usize, move |sent| plain_chunk(data_size, sent));

    let body = StreamBody::new(stream);
    Ok(Response::builder()
        .header("Content-Length", data_size.to_string())
        .body(BodyExt::boxed(body))
        .unwrap())
}

async fn plain_chunk(data_size: usize, sent: usize) -> Option<(Chunk, usize)> {
    if sent >= data_size {
        None
    } else {
        let chunk_size = std::cmp::min(STREAM_CHUNK_SIZE, data_size - sent);
        let chunk = vec![b'X'; chunk_size];
        Some((
            Ok::<_, Infallible>(Frame::data(Bytes::from(chunk))),
            sent + chunk_size,
        ))
    }
}
