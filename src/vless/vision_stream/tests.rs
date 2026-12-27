mod decisions;
mod native_decisions;
mod native_errors;
#[cfg(target_os = "linux")]
mod native_splice;
#[cfg(target_os = "linux")]
mod splice;

use super::*;
use crate::address::{Address, NetLocation};
use crate::async_stream::AsyncPing;
use crate::crypto::tls_deframer::TlsDeframer;
use crate::crypto::{CryptoTlsStream, TlsConnection, TlsReadMode};
use crate::reality::{RealityClientConfig, RealityServerConfig};
use futures::task::noop_waker_ref;
use std::collections::VecDeque;
use std::io::Write;
use std::sync::Arc;

mod datagrams;
mod fixtures;
mod handoff;
mod writes;
use fixtures::*;
use handoff::assert_initial_mode_transition;

#[test]
fn vision_rejects_streams_without_record_preservation() {
    let (client, server) = connection_pair(Backend::Tls13);
    for session in [client, server] {
        let is_server = session.is_server();
        let io = ScriptedIo {
            reads: VecDeque::new(),
        };
        let tls = CryptoTlsStream::new(io, session, None);
        let result = if is_server {
            VisionStream::new_server(tls, [7; 16], b"")
        } else {
            VisionStream::new_client(tls, [7; 16])
        };
        let error = result.err().expect("missing framing must be rejected");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}

#[test]
fn direct_write_waits_for_pending_tls_and_transport_flush() {
    for backend in BACKENDS {
        writes::check_pending(backend);
    }
}

#[test]
fn raw_write_direction_never_sends_tls_alerts() {
    let (_, session) = connection_pair(Backend::Tls13);
    let gate = Arc::new(std::sync::Mutex::new(WriteGate::default()));
    let io = GatedIo {
        input: ScriptedIo {
            reads: VecDeque::from([bytes::Bytes::from_static(b"\x17\x03\x03\x00\x03bad")]),
        },
        gate: gate.clone(),
    };
    let mut tls = CryptoTlsStream::new(io, session, Some(TlsDeframer::new()));
    let mut cx = Context::from_waker(noop_waker_ref());
    tls.start_raw_write(b"").unwrap();
    let mut bytes = [0; 8];
    let result = Pin::new(&mut tls).poll_read(&mut cx, &mut ReadBuf::new(&mut bytes));
    assert!(matches!(result, Poll::Ready(Err(_))));
    assert!(gate.lock().unwrap().output.is_empty());
}

#[test]
fn direct_write_never_sends_later_tls_alerts() {
    for backend in BACKENDS {
        for flush_first in [false, true] {
            for blocked in [false, true] {
                writes::no_alert(
                    backend,
                    writes::WriteState {
                        flush_first,
                        blocked,
                    },
                );
            }
        }
    }
}

#[test]
fn direct_transition_keeps_reads_live_under_output_backpressure() {
    for backend in BACKENDS {
        writes::backpressure(backend);
    }
}

#[test]
fn record_preservation_survives_pending_between_fragments() {
    for backend in BACKENDS {
        handoff::fragments(backend);
    }
}

#[tokio::test]
async fn vision_target_plain_udp_preserves_preread_and_following_records() {
    for backend in BACKENDS {
        for addon in [b"".as_slice(), b"\x0a\x10xtls-rprx-vision".as_slice()] {
            datagrams::plain(backend, addon).await;
        }
    }
}

#[tokio::test]
async fn xudp_preread_is_opaque_before_tls_detection() {
    for backend in BACKENDS {
        let (_, server) = connection_pair(backend);
        let (_, io) = tokio::io::duplex(1024);
        let data = b"prefix\x16\x03\x03\x00\x01\x01";
        let padded = crate::vless::vision_pad::pad_with_uuid_and_command(data, &[7; 16], 0, false);
        let mut stream = VisionStream::new_xudp_server(
            CryptoTlsStream::new(io, server, Some(TlsDeframer::new())),
            [7; 16],
            &padded,
        )
        .unwrap();
        assert_eq!(&stream.pending_read[..], data);
        assert!(!stream.filter.is_tls());
        for _ in 0..6 {
            stream.filter.decrement_filter_count();
        }
        assert!(stream.filter.is_filtering());
        stream.filter.decrement_filter_count();
        assert!(!stream.filter.is_filtering());
    }
}

#[tokio::test]
async fn vision_udp_client_uses_mux_and_exchanges_arbitrary_datagrams() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for backend in BACKENDS {
            for target in ["127.0.0.1:443", "[::1]:53", "localhost:123"] {
                datagrams::arbitrary(backend, target).await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vision_udp_small_tls_buffers_keep_the_initial_prefix_in_one_record() {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for backend in [Backend::Tls12, Backend::Tls13] {
            for size in [8, 1, 16, 20, 21, 22, 64, 1024] {
                datagrams::buffered(backend, size).await;
            }
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn vision_target_auth_fallback_preserves_all_plaintext() {
    for backend in BACKENDS {
        for invalid_version in [false, true] {
            datagrams::fallback(backend, invalid_version).await;
        }
    }
}

#[test]
fn closure_framed_tls_rejects_unclean_eof() {
    for backend in BACKENDS {
        for framed in [false, true] {
            let (_, session) = connection_pair(backend);
            let io = ScriptedIo {
                reads: VecDeque::from([bytes::Bytes::new()]),
            };
            let mut stream = CryptoTlsStream::new(io, session, framed.then(TlsDeframer::new));
            let mut cx = Context::from_waker(noop_waker_ref());
            let mut bytes = [0; 8];
            let mut buf = ReadBuf::new(&mut bytes);
            let result = Pin::new(&mut stream).poll_read(&mut cx, &mut buf);
            assert!(
                matches!(result, Poll::Ready(Err(ref error)) if error.kind() == io::ErrorKind::UnexpectedEof),
                "framed={framed}: {result:?}"
            );
        }
    }
}

#[test]
fn closure_vision_recognizes_close_notify_without_tcp_eof() {
    for backend in BACKENDS {
        handoff::close_notify(backend);
    }
}

#[test]
fn tls_handoff_preserves_partial_record() {
    for backend in BACKENDS {
        for split in [1, 2, 3, 4, 5, 10, 5000, usize::MAX] {
            handoff::partial(backend, split);
        }
    }
}

#[test]
fn direct_read_preserves_plaintext_beyond_the_read_buffer() {
    for backend in BACKENDS {
        for is_server in [false, true] {
            handoff::oversized(backend, is_server);
        }
    }
}

#[test]
fn tls_handoff_preserves_coalesced_direct_bytes() {
    for backend in BACKENDS {
        for raw_tail in [b"-three".as_slice(), b"\x17\x03\x03\x00\x03raw"] {
            handoff::coalesced(backend, raw_tail);
        }
    }
}

#[test]
fn client_response_preserves_coalesced_direct_bytes() {
    for backend in BACKENDS {
        for header_split in [0, 1, 3] {
            handoff::client_response(backend, header_split);
        }
    }
}

#[tokio::test]
async fn handshake_handoff_preserves_partial_record() {
    for backend in [Backend::Tls13, Backend::Reality] {
        handoff::handshake(backend).await;
    }
}

#[tokio::test]
async fn tls12_client_handshake_preserves_buffered_response() {
    let (mut client, mut server) = new_connections(Backend::Tls12);
    transfer_tls(&mut client, &mut server);
    transfer_tls(&mut server, &mut client);
    transfer_tls(&mut client, &mut server);
    assert!(client.is_handshaking());

    let uuid = [7; 16];
    let io = handoff::server_flight(&mut server);
    let tls = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        CryptoTlsStream::handshake(io, client, TlsReadMode::PreserveRecords, &[]),
    )
    .await
    .unwrap()
    .unwrap();
    let mut vision = VisionStream::new_client(tls, uuid).unwrap();
    assert_buffered_reads(&mut vision, b"one-two");
}

#[test]
fn transferred_records_are_read_before_polling_the_socket() {
    for backend in BACKENDS {
        let (client, mut server) = connection_pair(backend);
        let uuid = [7; 16];
        let mut response = vec![0, 0];
        response.extend_from_slice(&uuid);
        response.extend_from_slice(&[COMMAND_CONTINUE, 0, 3, 0, 0]);
        response.extend_from_slice(b"one");
        let mut deframer = TlsDeframer::new();
        deframer.feed(&encrypt(&mut server, &response));
        deframer.feed(&encrypt(&mut server, b"\x00\x00\x04\x00\x00-two"));
        let io = ScriptedIo {
            reads: VecDeque::new(),
        };
        let mut vision =
            VisionStream::new_client(CryptoTlsStream::new(io, client, Some(deframer)), uuid)
                .unwrap();
        assert_buffered_reads(&mut vision, b"one-two");
    }
}

#[test]
fn initial_direct_orders_plaintext_before_deframer_tail() {
    for backend in BACKENDS {
        let (mut client, mut server) = connection_pair(backend);
        let uuid = [7; 16];
        let mut initial = uuid.to_vec();
        initial.extend_from_slice(&[COMMAND_DIRECT, 0, 3, 0, 0]);
        initial.extend_from_slice(b"one");
        server.feed(&encrypt(&mut client, b"-two")).unwrap();
        let mut deframer = TlsDeframer::new();
        deframer.feed(b"-three");
        let io = ScriptedIo {
            reads: VecDeque::new(),
        };
        let mut vision = VisionStream::new_server(
            CryptoTlsStream::new(io, server, Some(deframer)),
            uuid,
            &initial,
        )
        .unwrap();
        assert_buffered_reads(&mut vision, b"one-two-three");
    }
}

#[test]
fn initial_end_preserves_queued_records_and_partial_ciphertext() {
    for backend in BACKENDS {
        handoff::queued(backend);
    }
}

#[test]
fn framed_tls_drains_large_preread_in_both_directions() {
    let payload = vec![b'Q'; 40_000];
    for backend in BACKENDS {
        let (mut client, mut server) = connection_pair(backend);
        let request = encrypt(&mut client, &payload);
        let response = encrypt(&mut server, &payload);
        for (session, ciphertext) in [(server, request), (client, response)] {
            let mut deframer = TlsDeframer::new();
            deframer.feed(&ciphertext);
            let io = ScriptedIo {
                reads: VecDeque::new(),
            };
            let mut stream = CryptoTlsStream::new(io, session, Some(deframer));
            assert_buffered_reads(&mut stream, &payload);
        }
    }
}

#[test]
fn framed_tls_without_vision_handoff_preserves_both_directions() {
    for backend in BACKENDS {
        let (mut client, mut server) = connection_pair(backend);
        let request = [encrypt(&mut client, b"one"), encrypt(&mut client, b"-two")].concat();
        let response = [
            encrypt(&mut server, b"three"),
            encrypt(&mut server, b"-four"),
        ]
        .concat();
        for (session, ciphertext, expected) in [
            (server, request, b"one-two".as_slice()),
            (client, response, b"three-four".as_slice()),
        ] {
            handoff::framed(session, ciphertext, expected);
        }
    }
}

#[test]
fn initial_end_preserves_session_plaintext() {
    assert_initial_mode_transition(UnpadCommand::End, b"-three");
}

#[test]
fn initial_end_accepts_empty_session() {
    assert_initial_mode_transition(UnpadCommand::End, b"");
}

#[test]
fn initial_direct_preserves_session_plaintext() {
    assert_initial_mode_transition(UnpadCommand::Direct, b"-three");
}

#[test]
fn initial_direct_accepts_empty_session() {
    assert_initial_mode_transition(UnpadCommand::Direct, b"");
}
