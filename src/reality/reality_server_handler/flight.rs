use super::*;
use std::io;
use tokio::io::AsyncRead;
pub(super) struct TargetFlight {
    pub(super) records: Vec<Bytes>,
    pub(super) remaining: Bytes,
    pub(super) usable: bool,
}
impl TargetFlight {
    pub(super) fn passthrough() -> Self {
        Self {
            records: Vec::new(),
            remaining: Bytes::new(),
            usable: false,
        }
    }
}
struct Collector {
    deframer: TlsDeframer,
    records: Vec<Bytes>,
}
enum Progress {
    Continue,
    Forward,
    Done,
}
impl Collector {
    fn accept(&mut self, bytes: &[u8], dest: &NetLocation, authenticated: bool) -> Progress {
        let first = self.records.is_empty();
        self.deframer.feed(bytes);
        if collect_target_records(&mut self.deframer, &mut self.records) {
            return Progress::Forward;
        }
        if first
            && let Some(record) = self.records.first()
            && !target_supports_tls13(record, dest, authenticated)
        {
            return Progress::Forward;
        }
        self.progress()
    }
    fn progress(&self) -> Progress {
        let Some(first_encrypted) = self.records.get(2) else {
            return Progress::Continue;
        };
        if first_encrypted.len() > 512 {
            // Combined mode: first encrypted record > 512 bytes contains all messages
            log::debug!(
                "REALITY: Combined mode detected (first encrypted record {} bytes > 512)",
                first_encrypted.len()
            );
            return Progress::Done;
        }
        self.separate()
    }

    fn separate(&self) -> Progress {
        // Separate mode: first encrypted record is small, need more records
        // Keep reading until we have 6 records (SH + CCS + 4 encrypted) or timeout
        // Mirror an already observed seventh record; do not add a target probe or wait for one.
        if self.records.len() < 6 || (self.records.len() == 6 && self.deframer.pending_bytes() != 0)
        {
            return Progress::Continue;
        }
        log::debug!(
            "REALITY: Separate mode detected, got {} records",
            self.records.len()
        );
        Progress::Done
    }
    fn finish(self, complete: bool) -> TargetFlight {
        let dest_records = self.records;
        let deframer = self.deframer;
        let remaining_data = deframer.into_remaining_data();
        let usable = complete && remaining_data.is_empty();
        Self::log_result(usable, dest_records.len(), remaining_data.len());
        TargetFlight {
            records: dest_records,
            remaining: remaining_data,
            usable,
        }
    }
    fn log_result(usable: bool, count: usize, remaining: usize) {
        if !usable {
            log::warn!(
                "REALITY: Dest handshake failed (got {} records), falling back to transparent forward",
                count
            );
        } else {
            log::debug!(
                "REALITY: Read {} records from dest ({} bytes remaining)",
                count,
                remaining
            );
        }
    }
}
pub(super) async fn read_target_flight(
    dest_stream: &mut (impl tokio::io::AsyncRead + Unpin + ?Sized),
    dest: &NetLocation,
    authenticated: bool,
) -> std::io::Result<TargetFlight> {
    // Read dest response until we have enough records. Use 512-byte heuristic like XTLS/REALITY:
    // first encrypted record > 512 bytes = combined mode, <= 512 bytes = separate mode
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut collector = Collector {
        deframer: TlsDeframer::new(),
        records: Vec::new(),
    };
    let mut buf = allocate_vec(8192).into_boxed_slice();
    loop {
        let n = read(dest_stream, &mut buf, deadline).await?;
        if n == 0 {
            return Ok(collector.finish(false));
        }
        match collector.accept(&buf[..n], dest, authenticated) {
            Progress::Continue => continue,
            Progress::Done => return Ok(collector.finish(true)),
            Progress::Forward => return Ok(collector.finish(false)),
        }
    }
}
async fn read(
    dest_stream: &mut (impl AsyncRead + Unpin + ?Sized),
    buf: &mut [u8],
    deadline: Instant,
) -> io::Result<usize> {
    match timeout_at(deadline, dest_stream.read(buf)).await {
        Ok(Ok(n)) => Ok(n),
        Ok(Err(e)) => Err(io::Error::other(format!(
            "REALITY: Error reading from dest: {}",
            e
        ))),
        Err(_) => {
            log::debug!("REALITY: Timeout reading from dest");
            Ok(0)
        }
    }
}
fn target_supports_tls13(record: &[u8], dest: &NetLocation, authenticated: bool) -> bool {
    let level = if authenticated {
        log::Level::Warn
    } else {
        log::Level::Debug
    };
    match parse_server_hello(record) {
        Ok(parsed) if parsed.is_tls13 && validate_server_key_share(record).is_ok() => {
            log::debug!("REALITY: Dest confirmed TLS 1.3");
            true
        }
        other => unsupported(level, dest, other.err().map(|error| error.to_string())),
    }
}

fn unsupported(level: log::Level, dest: &NetLocation, error: Option<String>) -> bool {
    match error {
        None => {
            log::log!(
                level,
                "REALITY: Dest {dest} has an unsupported TLS hello, forwarding transparently"
            );
            false
        }
        Some(error) => {
            log::log!(
                level,
                "REALITY: Failed to parse dest ServerHello: {error}, forwarding transparently"
            );
            false
        }
    }
}

fn collect_target_records(deframer: &mut TlsDeframer, records: &mut Vec<Bytes>) -> bool {
    loop {
        match deframer.next_record() {
            Ok(Some(record)) => {
                records.push(record);
                if records.len() > 7 {
                    return true;
                }
            }
            Ok(None) => return false,
            Err(error) => {
                log::debug!("REALITY: Invalid target record: {error}");
                return true;
            }
        }
    }
}
