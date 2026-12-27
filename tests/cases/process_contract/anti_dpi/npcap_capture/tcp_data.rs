use std::{io, time::Duration};

use super::{Capture, CapturedTcpSegment, LoopbackTcp, parse_loopback_tcp};

const MAX_TEST_PAYLOAD: usize = u16::MAX as usize;

impl Capture {
    /// Captures records that add coverage after the matching client SYN.
    pub(in super::super) async fn receive_tcp_data(
        &mut self,
        source_port: u16,
        expected_payload: &[u8],
        timeout: Duration,
    ) -> io::Result<Vec<CapturedTcpSegment>> {
        Self::validate_request(source_port, expected_payload)?;
        let destination_port = self.destination.port();
        let mut coverage = Coverage::new(expected_payload);
        let segments = self
            .receive_matching(
                timeout,
                "expected TCP sequence coverage was not captured",
                |record| coverage.observe_packet(record, source_port, destination_port),
            )
            .await?;
        self.check_reported_capture_drops()?;
        Ok(segments)
    }

    fn validate_request(source_port: u16, expected_payload: &[u8]) -> io::Result<()> {
        if source_port == 0 || !(1..=MAX_TEST_PAYLOAD).contains(&expected_payload.len()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected an owned TCP source port and a nonempty bounded payload",
            ));
        }
        Ok(())
    }
}

struct Coverage<'a> {
    expected: &'a [u8],
    covered: Vec<bool>,
    remaining: usize,
    first_sequence: Option<u32>,
    first_data: Option<Duration>,
    last_data: Option<Duration>,
    segments: Vec<CapturedTcpSegment>,
}

impl<'a> Coverage<'a> {
    fn observe_packet(
        &mut self,
        record: super::CapturedPacket<'_>,
        source_port: u16,
        destination_port: u16,
    ) -> io::Result<Option<Vec<CapturedTcpSegment>>> {
        let Some(tcp) = parse_loopback_tcp(record.bytes, destination_port)
            .filter(|tcp| tcp.source_port == source_port)
        else {
            return Ok(None);
        };
        self.observe(tcp, record.timestamp)
    }

    fn new(expected: &'a [u8]) -> Self {
        Self {
            expected,
            covered: vec![false; expected.len()],
            remaining: expected.len(),
            first_sequence: None,
            first_data: None,
            last_data: None,
            segments: Vec::new(),
        }
    }

    fn observe(
        &mut self,
        tcp: LoopbackTcp<'_>,
        timestamp: Option<Duration>,
    ) -> io::Result<Option<Vec<CapturedTcpSegment>>> {
        let sequence = self.observe_sequence(&tcp)?;
        if tcp.payload.is_empty() {
            return Ok(None);
        }
        let first = self
            .first_sequence
            .ok_or_else(|| invalid("TCP data arrived without its SYN capture"))?;
        let offset = sequence.wrapping_sub(first) as usize;
        let timestamp = timestamp.ok_or_else(|| invalid("invalid Npcap timestamp for TCP data"))?;
        self.record(offset, tcp.payload, timestamp)?;
        Ok((self.remaining == 0).then(|| std::mem::take(&mut self.segments)))
    }

    fn observe_sequence(&mut self, tcp: &LoopbackTcp<'_>) -> io::Result<u32> {
        if tcp.flags & 0x04 != 0 || (tcp.flags & 0x02 != 0 && !tcp.payload.is_empty()) {
            return Err(invalid("unexpected TCP reset or SYN data in the capture"));
        }
        let sequence = if tcp.is_syn() {
            let first = tcp.sequence.wrapping_add(1);
            if *self.first_sequence.get_or_insert(first) != first {
                return Err(invalid(
                    "conflicting SYN sequence for the selected TCP socket",
                ));
            }
            first
        } else {
            tcp.sequence
        };
        Ok(sequence)
    }

    fn record(&mut self, offset: usize, payload: &[u8], timestamp: Duration) -> io::Result<()> {
        let range = offset..offset.saturating_add(payload.len());
        if self.expected.get(range.clone()) != Some(payload) {
            return Err(invalid(
                "captured TCP data conflicts with the expected byte range",
            ));
        }
        let elapsed = self.elapsed(timestamp)?;
        let new_bytes = self.mark_coverage(range);
        if new_bytes != 0 {
            self.remaining -= new_bytes;
            self.segments.push(CapturedTcpSegment {
                offset,
                len: payload.len(),
                elapsed,
            });
        }
        Ok(())
    }

    fn mark_coverage(&mut self, range: std::ops::Range<usize>) -> usize {
        let mut new_bytes = 0;
        for covered in &mut self.covered[range] {
            new_bytes += usize::from(!*covered);
            *covered = true;
        }
        new_bytes
    }

    fn elapsed(&mut self, timestamp: Duration) -> io::Result<Duration> {
        if self.last_data.is_some_and(|last| timestamp < last) {
            return Err(invalid(
                "Npcap timestamps moved backwards during TCP capture",
            ));
        }
        self.last_data = Some(timestamp);
        let elapsed = timestamp - *self.first_data.get_or_insert(timestamp);
        Ok(elapsed)
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[test]
fn tcp_coverage_handles_wrap_overlap_and_duplicates_without_hiding_gaps() {
    let mut coverage = Coverage::new(b"abcdef");
    check_flags(&mut coverage);
    check_overlap(&mut coverage);
    let complete = observe(&mut coverage, 0x10, 2, b"ef", 8).unwrap().unwrap();
    let offsets = complete
        .iter()
        .map(|segment| (segment.offset, segment.len, segment.elapsed.as_millis()))
        .collect::<Vec<_>>();
    assert_eq!(offsets, [(2, 3, 0), (0, 3, 3), (4, 2, 5)]);
}

fn check_flags(coverage: &mut Coverage<'_>) {
    for (flags, payload) in [(0x04, &b""[..]), (0x02, &b"abc"[..])] {
        assert_eq!(
            observe(coverage, flags, u32::MAX - 2, payload, 0)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
    assert!(
        observe(coverage, 0x02, u32::MAX - 2, b"", 0)
            .unwrap()
            .is_none()
    );
}

fn check_overlap(coverage: &mut Coverage<'_>) {
    assert!(observe(coverage, 0x10, 0, b"cde", 3).unwrap().is_none());
    assert!(observe(coverage, 0x10, 0, b"cde", 4).unwrap().is_none());
    assert_eq!(
        observe(coverage, 0x10, 1, b"X", 5).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(
        observe(coverage, 0x10, u32::MAX - 1, b"abc", 6)
            .unwrap()
            .is_none()
    );
}

#[test]
fn tcp_coverage_handles_wrap_overlap_rejecting_backwards_duplicate_timestamps() {
    let mut coverage = Coverage::new(b"abc");
    let start = Duration::from_secs(10);
    let later = start + Duration::from_millis(2);
    coverage.record(0, b"a", start).unwrap();
    coverage.record(0, b"a", later).unwrap();
    let error = coverage
        .record(0, b"a", start + Duration::from_millis(1))
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(coverage.remaining, 2);
}

fn observe(
    coverage: &mut Coverage<'_>,
    flags: u8,
    sequence: u32,
    payload: &[u8],
    elapsed: u64,
) -> io::Result<Option<Vec<CapturedTcpSegment>>> {
    let first = Duration::from_secs(10);
    coverage.observe(
        LoopbackTcp {
            source_port: 1,
            sequence,
            flags,
            payload,
            ttl: 64,
        },
        Some(first + Duration::from_millis(elapsed)),
    )
}
