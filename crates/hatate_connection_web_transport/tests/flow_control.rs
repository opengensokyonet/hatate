//! Two HTTP/3 endpoints and a peer that can deliberately exceed a limit.
mod common;
use common::*;
use hatate_connection::quic::StreamDirection::*;
use hatate_connection_web_transport::{
    FlowControlError, NextEventError, ResponseError, Session, SessionEnd, WriteResponseError,
};
use hatate_wire_web_transport::{
    WtInitialMaxData, WtInitialMaxStreamsBidi, WtInitialMaxStreamsUni,
};
use nitori_io::prelude::*;
use sakuya_var_int::VarInt;
use std::{
    pin::{Pin, pin},
    task::Poll,
};

fn limits() -> Locals {
    let mut config = Locals::default();
    config.web_transport.initial_max_streams_uni =
        Some(WtInitialMaxStreamsUni::new(VarInt::from_u32(1)).unwrap());
    config.web_transport.initial_max_streams_bidi =
        Some(WtInitialMaxStreamsBidi::new(VarInt::from_u32(1)).unwrap());
    config.web_transport.initial_max_data = Some(WtInitialMaxData::new(VarInt::from_u32(4)));
    config
}
#[test]
fn bilateral_negotiation_and_open_cancellation() {
    for (local, remote) in [(false, false), (true, false), (false, true), (true, true)] {
        let settings = |enabled| if enabled { limits() } else { Locals::default() };
        let (c, s) = pair(settings(local), settings(remote));
        let both = establish(&c, &s, "/on");
        let client = &both.client_session.session;
        c.layer.limit_unidirectional_streams(3);
        {
            let mut wait = pin!(client.open_unidirectional());
            assert!(poll(wait.as_mut()).is_pending());
            c.layer.limit_unidirectional_streams(4);
            assert_eq!(client.can_open(Unidirectional).unwrap(), !(local && remote));
        }
        assert!(client.can_open(Unidirectional).unwrap());
        let _first = complete(&[&c], client.open_unidirectional()).unwrap();
        c.layer.limit_unidirectional_streams(6);
        assert_eq!(client.can_open(Unidirectional).unwrap(), !(local && remote));
        assert!(client.can_open(Bidirectional).unwrap());
    }
}

#[test]
fn credit_crosses_connect_and_bidirectional_slots_wait_for_both_ends() {
    let (c, s) = pair(limits(), limits());
    let mut both = establish(&c, &s, "/return");
    let a = &both.client_session.session;
    let b = &both.server_session.session;
    let mut local = complete(&[&c], a.open_bidirectional()).unwrap();
    let mut remote = complete(&[&c, &s], b.accept_bidirectional()).unwrap();
    let mut more = pin!(a.wait_for_credit(Bidirectional));
    assert!(poll(more.as_mut()).is_pending());
    {
        let mut write = pin!(local.send.write_all_unpin(&b"123456"[..], ()));
        assert!(poll(write.as_mut()).is_pending());
        let four = complete(
            &[&s],
            remote
                .receive
                .read_chunk_unpin(std::num::NonZeroUsize::new(6).unwrap()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(four.chunk.as_ref(), b"1234");
        assert!(poll(Pin::new(&mut both.server_session.driver)).is_pending());
        assert!(poll(Pin::new(&mut both.client_session.driver)).is_pending());
        assert!(matches!(poll(write.as_mut()), Poll::Ready(Ok(_))));
    }
    local.send.finish().unwrap();
    let mut tail = Vec::new();
    complete(&[&c, &s], remote.receive.read_to_end_unpin(&mut tail)).unwrap();
    assert_eq!(tail, b"56");
    settle(&c, &s);
    assert!(poll(Pin::new(&mut both.server_session.driver)).is_pending());
    assert!(poll(Pin::new(&mut both.client_session.driver)).is_pending());
    assert!(poll(more.as_mut()).is_pending());
    remote.send.finish().unwrap();
    settle(&c, &s);
    assert!(poll(Pin::new(&mut both.server_session.driver)).is_pending());
    assert!(poll(Pin::new(&mut both.client_session.driver)).is_pending());
    assert!(matches!(poll(more.as_mut()), Poll::Ready(Ok(()))));
}

#[test]
fn excess_without_application_reads() {
    for established in [false, true] {
        let (c, s) = pair(limits(), limits());
        let streams = request_streams(&c, &s, connect("/limit"));
        let server = Session::declare(streams.server).unwrap();
        let send = || {
            let io = c.layer.open_unidirectional();
            io.write(&[0x40, 0x54, 0, 1, 2, 3, 4, 5]);
            settle(&c, &s);
            io
        };
        let expected = FlowControlError::DataLimitExceeded;
        if established {
            let mut server = running(write_response(&[&c, &s], server, response(200)));
            let _stream = send();
            assert_eq!(
                poll(Pin::new(&mut server.driver)),
                Poll::Ready(SessionEnd::FlowControl { source: expected })
            );
            assert!(matches!(
                poll(pin!(server.reader.next_event())),
                Poll::Ready(Err(NextEventError::FlowControl { source })) if source == expected
            ));
        } else {
            let _stream = send();
            assert!(matches!(
                poll(pin!(server.write_response(response(200)))),
                Poll::Ready(Err(ResponseError::Terminated {
                    source: WriteResponseError::Inactive { source }
                })) if source.end == SessionEnd::FlowControl { source: expected }
            ));
        }
    }
}

#[test]
fn rejected_early_stream_counts_at_declaration() {
    // The first four fit exactly. Only the refused fifth makes this an excess.
    let mut server = limits();
    server.web_transport.initial_max_streams_uni =
        Some(WtInitialMaxStreamsUni::new(VarInt::from_u32(4)).unwrap());
    let (c, s) = pair(limits(), server);
    let streams = request_streams(&c, &s, connect("/early"));
    let mut senders = Vec::new();
    for _ in 0..5 {
        let io = c.layer.open_unidirectional();
        io.write(&[0x40, 0x54, 0]);
        senders.push(io);
    }
    settle(&c, &s);
    assert_eq!(
        senders[4].stopped(),
        Some(hatate_wire_web_transport::WT_BUFFERED_STREAM_REJECTED)
    );
    let server = Session::declare(streams.server).unwrap();
    assert!(matches!(
        poll(pin!(server.write_response(response(200)))),
        Poll::Ready(Err(ResponseError::Terminated {
            source: WriteResponseError::Inactive { source }
        })) if source.end == SessionEnd::FlowControl { source: FlowControlError::StreamLimitExceeded }
    ));
}

#[test]
fn blocked_data_advances_a_subthreshold_read_even_if_the_report_arrived_first() {
    for report_first in [false, true] {
        let (c, s) = pair(limits(), limits());
        let mut both = establish(&c, &s, "/blocked");
        let mut local = complete(&[&c], both.client_session.session.open_unidirectional()).unwrap();
        let mut remote = complete(
            &[&c, &s],
            both.server_session.session.accept_unidirectional(),
        )
        .unwrap();
        complete(&[&c], local.write_all_unpin(&b"1234"[..], ())).unwrap();
        let mut write = pin!(local.write_all_unpin(&b"5"[..], ()));
        assert!(poll(write.as_mut()).is_pending());
        if report_first {
            assert!(poll(Pin::new(&mut both.client_session.driver)).is_pending());
            assert!(poll(Pin::new(&mut both.server_session.driver)).is_pending());
            assert!(poll(write.as_mut()).is_pending());
        }
        let first = complete(&[&s], remote.read_chunk_unpin(std::num::NonZeroUsize::MIN))
            .unwrap()
            .unwrap();
        assert_eq!(first.chunk.as_ref(), b"1");
        assert!(poll(Pin::new(&mut both.server_session.driver)).is_pending());
        assert!(poll(Pin::new(&mut both.client_session.driver)).is_pending());
        if !report_first {
            assert!(poll(write.as_mut()).is_pending());
            assert!(poll(Pin::new(&mut both.server_session.driver)).is_pending());
            assert!(poll(Pin::new(&mut both.client_session.driver)).is_pending());
        }
        assert!(matches!(poll(write.as_mut()), Poll::Ready(Ok(_))));
    }
}

#[test]
fn transport_backpressure_does_not_hold_byte_credit() {
    let (c, s) = pair(limits(), limits());
    let both = establish(&c, &s, "/refund");
    c.layer.limit_next_write(3);
    let mut uni = complete(&[&c], both.client_session.session.open_unidirectional()).unwrap();
    let mut blocked = pin!(uni.write_all_unpin(&b"1234"[..], ()));
    assert!(poll(blocked.as_mut()).is_pending());
    let mut bi = complete(&[&c], both.client_session.session.open_bidirectional()).unwrap();
    assert!(matches!(
        poll(pin!(bi.send.write_all_unpin(&b"abcd"[..], ()))),
        Poll::Ready(Ok(_))
    ));
    bi.send.finish().unwrap();
}

#[test]
fn pending_handshake_reader_wakes_on_peer_stream_excess() {
    use hatate_connection_web_transport::{ReadResponseError, ResponseHeaders};
    let (c, s) = pair(limits(), limits());
    let streams = request_streams(&c, &s, connect("/handshake"));
    let session = Session::declare(streams.client).unwrap();
    let mut read = pin!(session.read_response::<ResponseHeaders>());
    let wake = std::sync::Arc::new(Signal::default());
    assert!(wake.poll(read.as_mut()).is_pending());
    wake.take();
    let first = s.layer.open_unidirectional();
    first.write(&[0x40, 0x54, 0]);
    let second = s.layer.open_unidirectional();
    second.write(&[0x40, 0x54, 0]);
    settle(&c, &s);
    assert!(wake.take());
    assert!(matches!(
        poll(read.as_mut()),
        Poll::Ready(Err(ResponseError::Terminated {
            source: ReadResponseError::Inactive { source }
        })) if source.end == SessionEnd::FlowControl { source: FlowControlError::StreamLimitExceeded }
    ));
}

#[test]
fn zero_window_allows_headers_and_fin_but_no_data() {
    let mut server = limits();
    server.web_transport.initial_max_data = None;
    let (c, s) = pair(limits(), server);
    let mut both = establish(&c, &s, "/zero");
    let mut send = complete(&[&c], both.client_session.session.open_unidirectional()).unwrap();
    let mut recv = complete(&[&s], both.server_session.session.accept_unidirectional()).unwrap();
    assert!(poll(pin!(send.write_all_unpin(&b"x"[..], ()))).is_pending());
    send.finish().unwrap();
    assert!(complete(&[&s], at_end(&mut recv)).unwrap());
    settle(&c, &s);
    assert!(poll(Pin::new(&mut both.server_session.driver)).is_pending());
    assert!(poll(Pin::new(&mut both.client_session.driver)).is_pending());
    assert!(
        both.client_session
            .session
            .can_open(Unidirectional)
            .unwrap()
    );
}

#[test]
fn enabling_flow_control_keeps_single_session_admission() {
    use hatate_connection_extended_connect::Headers;
    use hatate_connection_web_transport::DeclareSessionError;
    let (c, s) = pair(limits(), limits());
    let _first = establish(&c, &s, "/one");
    let mut second = request_streams(&c, &s, connect("/two"));
    assert!(matches!(
        Session::declare(second.server),
        Err(DeclareSessionError::ExcessiveSession)
    ));
    let response = complete(
        &[&c, &s],
        second
            .client
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    assert_eq!(
        reset_code(response),
        hatate_wire::error_code::ErrorCode::H3_REQUEST_REJECTED
    );
}

#[test]
fn an_unaccepted_reset_does_not_grant_a_stream() {
    let (c, s) = pair(limits(), limits());
    let mut both = establish(&c, &s, "/reset");
    let stream = complete(&[&c], both.client_session.session.open_unidirectional()).unwrap();
    drop(stream);
    settle(&c, &s);
    assert!(poll(Pin::new(&mut both.server_session.driver)).is_pending());
    assert!(poll(Pin::new(&mut both.client_session.driver)).is_pending());
    assert!(
        !both
            .client_session
            .session
            .can_open(Unidirectional)
            .unwrap()
    );
    drop(complete(&[&s], both.server_session.session.accept_unidirectional()).unwrap());
    settle(&c, &s);
    assert!(poll(Pin::new(&mut both.server_session.driver)).is_pending());
    assert!(poll(Pin::new(&mut both.client_session.driver)).is_pending());
    assert!(
        both.client_session
            .session
            .can_open(Unidirectional)
            .unwrap()
    );
}
