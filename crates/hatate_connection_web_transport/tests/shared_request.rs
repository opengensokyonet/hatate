//! Declaration can take over only a request with no external datagram handles.
mod common;

use std::mem::swap;

use bytes::Bytes;
use common::{
    CLIENT_CONTROL, End, Locals, Request, Wt, bytes, complete, connect, connect_for, default_pair,
    from_ends, get, into_ends, read_response, receive, receiver_of, request_streams, reset_code,
    response, send, sender_of, settle, share_receiver, share_sender, stop_code, wire_connect,
    write_raw, write_response,
};
use hatate_connection::{
    Data, DataStreamReader, HeadersFrame, RequestStreamFrame, quic::DatagramLayer as _,
    test_support::memory_layers,
};
use hatate_connection_datagram::{
    HttpDatagramControl as _, NoDatagramSemanticsError, StopReceivingDatagrams as _,
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{
    ClientRequirement, DeclareDatagramError, DeclareSessionError, Session, SessionState,
};
use hatate_wire::{Role, error_code::ErrorCode};
use nitori_codec::EncodeInto as _;
use nitori_sync::IsExclusive as _;

fn shared<R: hatate_connection::RequestStreamRole>(mut request: Request<Wt, R>) -> Request<Wt, R> {
    let id = request.send.http().id();
    let Err(DeclareSessionError::SharedRequest { mut request }) = Session::declare(request) else {
        panic!("expected the shared request back")
    };
    assert_eq!(request.send.http().id(), id);
    assert!(request.send.http().is_paired_with(request.receive.http()));
    request
}

/// Declares a session on `request`, whose datagrams the application used
/// before, and gives the request back.
fn already_open<R: hatate_connection::RequestStreamRole>(
    mut request: Request<Wt, R>,
) -> Request<Wt, R> {
    let id = request.send.http().id();
    let Err(DeclareSessionError::DatagramsDeclined {
        mut request,
        source,
    }) = Session::declare(request)
    else {
        panic!("expected the request back, whose datagrams were used")
    };
    assert_eq!(source, DeclareDatagramError::AlreadyOpen);
    assert_eq!(request.send.http().id(), id);
    assert!(request.send.http().is_paired_with(request.receive.http()));
    request
}

#[test]
fn unused_copies_keep_the_queue_and_allow_an_immediate_retry() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let streams = request_streams(&client, &server, connect("/session"));
    let queue = |payload| {
        client
            .layer
            .send_datagram(Bytes::from_static(payload))
            .unwrap()
    };
    // Only the client sender and the server receiver have external users.
    let mut local = into_ends(streams.client);
    let mut remote = into_ends(streams.server);
    let sender = sender_of(&mut local.send);
    let receiver = receiver_of(&mut remote.receive);
    queue(b"\x00queued");
    settle(&client, &server);
    assert!(local.receive.is_exclusive());
    assert!(!local.send.is_exclusive());
    assert!(!remote.receive.is_exclusive());
    assert!(remote.send.is_exclusive());
    let local = into_ends(shared(from_ends(local)));
    let remote = into_ends(shared(from_ends(remote)));
    queue(b"\x00after");
    settle(&client, &server);

    drop(sender);
    assert!(local.send.is_exclusive());
    let mut local = Session::declare(from_ends(local)).unwrap();
    drop(receiver);
    assert!(remote.receive.is_exclusive());
    let mut remote = Session::declare(from_ends(remote)).unwrap();
    write_response(&ends, &mut remote, response(200));
    assert_eq!(read_response(&client, &server, &mut local), 200);
    assert_eq!(remote.state(), SessionState::Established);
    assert_eq!(local.state(), SessionState::Established);
    let mut receiver = remote.datagram_receiver().clone();
    for expected in [b"queued".as_slice(), b"after"] {
        let received = complete(&ends, receive(&mut receiver)).unwrap().unwrap();
        assert_eq!(bytes(received), expected);
    }
}

#[test]
fn copies_that_sent_or_received_leave_the_datagrams_to_the_application() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let streams = request_streams(&client, &server, connect("/session"));
    let (mut sender, writer) = share_sender(streams.client.send);
    let (mut receiver, reader) = share_receiver(streams.server.receive);
    let local = Request {
        receive: streams.client.receive,
        send: writer,
    };
    let remote = Request {
        receive: reader,
        send: streams.server.send,
    };
    send(&mut sender, Bytes::from_static(b"first")).unwrap();
    let received = complete(&ends, receive(&mut receiver)).unwrap().unwrap();
    assert_eq!(bytes(received), b"first");

    // The copies are still there, which is not what stands in the way.
    let local = already_open(local);
    let remote = already_open(remote);
    send(&mut sender, Bytes::from_static(b"second")).unwrap();
    let received = complete(&ends, receive(&mut receiver)).unwrap().unwrap();
    assert_eq!(bytes(received), b"second");
    drop((sender, receiver));
    already_open(local);
    already_open(remote);
}

/// A receiver that only waited took no datagram, but nothing else may answer
/// for the request.
#[test]
fn a_receive_that_waited_and_was_dropped_is_a_use() {
    use common::poll;
    use std::pin::pin;

    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, connect("/session"));
    let (mut receiver, reader) = share_receiver(streams.server.receive);
    assert!(poll(pin!(receive(&mut receiver))).is_pending());
    drop(receiver);
    already_open(Request {
        receive: reader,
        send: streams.server.send,
    });
}

#[test]
fn the_server_does_not_stop_or_reset_a_shared_request_for_missing_settings_or_support() {
    let (peer, layer) = memory_layers();
    layer.set_peer_advertises_reset_stream_at(false);
    let server = End::<Wt>::new(layer, Role::Server, Locals::default().list());
    server.poll_driver();
    let raw = peer.open_bidirectional();
    raw.send.write(&wire_connect());
    let mut request = complete(&[&server], server.handle.accept_request()).unwrap();
    assert!(matches!(
        complete(&[&server], request.receive.next_frame::<Headers>()),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));

    let sender;
    (sender, request.send) = share_sender(request.send);
    let request = shared(request);
    assert_eq!(raw.send.stopped(), None);
    assert_eq!(raw.receive.reset_code(), None);
    drop(sender);
    let Err(DeclareSessionError::SettingsPending { mut request }) = Session::declare(request)
    else {
        panic!("expected to wait for SETTINGS")
    };

    let control = peer.open_unidirectional();
    control.write(&CLIENT_CONTROL);
    complete(&[&server], server.handle.peer_settings(|_| ())).unwrap();
    let sender;
    (sender, request.send) = share_sender(request.send);
    let request = shared(request);
    assert_eq!(raw.send.stopped(), None);
    assert_eq!(raw.receive.reset_code(), None);
    drop(sender);
    assert!(matches!(
        Session::declare(request),
        Err(DeclareSessionError::ClientRequirementNotMet {
            requirement: ClientRequirement::ResetStreamAt
        })
    ));
    assert_eq!(raw.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(raw.receive.reset_code(), Some(ErrorCode::H3_MESSAGE_ERROR));
}

#[test]
fn a_shared_request_is_not_reset_for_exceeding_the_session_limit() {
    let (client, server) = default_pair();
    let first = request_streams(&client, &server, connect("/active"));
    let active = Session::declare(first.server).unwrap();
    let mut second = request_streams(&client, &server, connect("/second"));
    let receiver;
    (receiver, second.server.receive) = share_receiver(second.server.receive);
    let mut request = shared(second.server);
    let ends = [&client, &server];
    complete(
        &ends,
        HeadersFrame(response(103)).encode_into(&mut request.send),
    )
    .unwrap();
    assert!(matches!(
        complete(&ends, second.client.receive.next_frame::<Headers>()),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    drop(receiver);
    assert!(matches!(
        Session::declare(request),
        Err(DeclareSessionError::ExcessiveSession)
    ));
    let read = complete(&ends, second.client.receive.next_frame::<Headers>());
    assert_eq!(reset_code(read), ErrorCode::H3_REQUEST_REJECTED);
    assert_eq!(active.state(), SessionState::Declared);
}

#[test]
fn a_final_response_already_read_takes_precedence_over_a_shared_receiver() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server, connect("/late"));
    let receiver;
    (receiver, streams.client.receive) = share_receiver(streams.client.receive);
    let ends = [&client, &server];
    complete(
        &ends,
        HeadersFrame(response(404)).encode_into(&mut streams.server.send),
    )
    .unwrap();
    assert!(matches!(
        complete(&ends, streams.client.receive.next_frame::<Headers>()),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    assert!(matches!(
        Session::declare(streams.client),
        Err(DeclareSessionError::FinalResponseReached { .. })
    ));
    drop(receiver);
}

#[test]
fn a_mismatch_connection_end_and_wrong_request_form_all_precede_sharing() {
    let (client, server) = default_pair();
    let mut first = request_streams(&client, &server, get());
    let mut second = request_streams(&client, &server, get());
    let sender;
    (sender, first.client.send) = share_sender(first.client.send);
    let Err(DeclareSessionError::NotExtendedConnect { request }) = Session::declare(first.client)
    else {
        panic!("expected the wrong request form")
    };
    first.client = request;

    client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&client, &server);
    swap(&mut first.client.receive, &mut second.client.receive);
    let Err(DeclareSessionError::MismatchedRequest { mut request }) =
        Session::declare(first.client)
    else {
        panic!("expected mismatched ends")
    };
    swap(&mut request.receive, &mut second.client.receive);
    assert!(matches!(
        Session::declare(request),
        Err(DeclareSessionError::ConnectionEnded { .. })
    ));
    drop(sender);
}

#[test]
fn a_datagram_denial_is_not_a_final_response() {
    for use_sender in [true, false] {
        let (client, server) = default_pair();
        // The connection knows that WebTransport uses datagrams, and nothing
        // of this protocol.
        let req = request_streams(&client, &server, connect_for("unlisted", "/denied"));
        let request = into_ends(req.server);
        if use_sender {
            request.send.forbid_datagrams().unwrap();
        } else {
            request.receive.forbid_datagrams().unwrap();
        }
        assert!(request.receive.is_exclusive());
        assert!(request.send.is_exclusive());
        let Err(DeclareSessionError::DatagramsDeclined { source, request }) =
            Session::declare(from_ends(request))
        else {
            panic!("the session should report the datagram decision, not a final response")
        };
        assert_eq!(source, NoDatagramSemanticsError.into());
        let request = into_ends(request);
        assert!(request.receive.is_exclusive() && request.send.is_exclusive());
        let mut request = from_ends(request);
        // No data was sent on this request. It can still carry an ordinary response.
        complete(
            &[&client, &server],
            HeadersFrame(response(403)).encode_into(&mut request.send),
        )
        .unwrap();
        assert!(matches!(
            Session::declare(request),
            Err(DeclareSessionError::FinalResponseReached { .. })
        ));
        // The refusal must not have used the single session slot.
        let next = request_streams(&client, &server, connect("/next"));
        let _next_session = Session::declare(next.server).unwrap();
    }
}

#[test]
fn a_datagram_abort_stops_the_next_body_operation_even_inside_a_frame() {
    use common::{at_end, poll};
    use hatate_connection::{ReadRequestStreamError, WriteRequestStreamError};
    use hatate_wire_datagram::H3_DATAGRAM_ERROR;
    use nitori_io::prelude::*;
    use std::{num::NonZeroUsize, pin::pin, task::Poll};

    #[derive(Clone, Copy, Debug)]
    enum Operation {
        Read,
        Chunk,
        Skip,
        End,
    }

    for wait_for_header in [false, true] {
        for op in [
            Operation::Read,
            Operation::Chunk,
            Operation::Skip,
            Operation::End,
        ] {
            let (client, server) = default_pair();
            let ends = [&client, &server];
            let mut streams = request_streams(&client, &server, get());
            let payload = if wait_for_header {
                b"a".as_slice()
            } else {
                b"ab".as_slice()
            };
            complete(&ends, Data(payload).encode_into(&mut streams.client.send)).unwrap();
            let mut reader = pin!(DataStreamReader::new(streams.server.receive));
            let mut data = reader.as_mut();
            let first = complete(&ends, data.read_chunk_unpin(NonZeroUsize::MIN))
                .unwrap()
                .unwrap();
            assert_eq!(bytes(first.chunk), b"a");
            if wait_for_header {
                // The next operation resumes the cancelled header read,
                // with no further stream bytes available.
                assert!(poll(pin!(data.read_chunk_unpin(NonZeroUsize::MIN))).is_pending());
            }

            // An ordinary request has no datagram semantics.
            client
                .layer
                .send_datagram(Bytes::from_static(b"\x00no semantics"))
                .unwrap();
            settle(&client, &server);
            let result = match op {
                Operation::Read => {
                    let mut out = [0; 1];
                    poll(pin!(data.read_unpin(&mut out.as_mut_slice()))).map_ok(drop)
                }
                Operation::Chunk => {
                    poll(pin!(data.read_chunk_unpin(NonZeroUsize::MIN))).map_ok(drop)
                }
                Operation::Skip => poll(pin!(data.skip_unpin(1usize))).map_ok(drop),
                Operation::End => poll(pin!(at_end(&mut data))).map_ok(drop),
            };
            assert!(
                matches!(
                    result,
                    Poll::Ready(Err(ReadRequestStreamError::DatagramWithoutSemantics))
                ),
                "{op:?}, waiting for header {wait_for_header}: {result:?}"
            );
            let Err(WriteRequestStreamError::Stream { source }) = complete(
                &ends,
                Data(b"more".as_slice()).encode_into(&mut streams.client.send),
            ) else {
                panic!("the body reader did not stop the peer");
            };
            assert_eq!(
                source.source,
                hatate_connection::test_support::MemoryWriteError::Stopped {
                    code: H3_DATAGRAM_ERROR,
                }
            );
        }
    }
}

#[test]
fn a_datagram_abort_stops_reads_of_a_borrowed_data_payload() {
    use common::poll;
    use hatate_connection::{Data, ReadRequestStreamError};
    use hatate_wire::error_code::ErrorCodeOf as _;
    use hatate_wire_datagram::H3_DATAGRAM_ERROR;
    use nitori_io::prelude::*;
    use std::{num::NonZeroUsize, pin::pin, task::Poll};

    #[derive(Clone, Copy, Debug)]
    enum Operation {
        Read,
        Chunk,
        Skip,
    }

    for op in [Operation::Read, Operation::Chunk, Operation::Skip] {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        let mut streams = request_streams(&client, &server, get());
        complete(
            &ends,
            Data(b"ab".as_slice()).encode_into(&mut streams.client.send),
        )
        .unwrap();
        let mut reader = streams.server.receive;
        let Some(RequestStreamFrame::Data(mut payload)) =
            complete(&ends, reader.next_frame::<Headers>()).unwrap()
        else {
            panic!("expected a DATA payload");
        };
        let first = complete(&ends, payload.read_chunk(NonZeroUsize::MIN))
            .unwrap()
            .unwrap();
        assert_eq!(bytes(first.chunk), b"a");

        client
            .layer
            .send_datagram(Bytes::from_static(b"\x00no semantics"))
            .unwrap();
        settle(&client, &server);
        let mut peer = streams.client.send.into_send_stream().unwrap();
        let result = match op {
            Operation::Read => {
                let mut out = [0; 1];
                poll(pin!(payload.read(&mut out.as_mut_slice()))).map_ok(drop)
            }
            Operation::Chunk => poll(pin!(payload.read_chunk(NonZeroUsize::MIN))).map_ok(drop),
            Operation::Skip => poll(pin!(payload.skip(1usize))).map_ok(drop),
        };
        assert!(
            matches!(&result, Poll::Ready(Err(error)) if error.error_code() == Some(H3_DATAGRAM_ERROR)),
            "{op:?}: {result:?}"
        );
        assert!(matches!(
            result,
            Poll::Ready(Err(ReadRequestStreamError::DatagramWithoutSemantics))
        ));
        assert!(matches!(
            poll(pin!(payload.remaining_len())),
            Poll::Ready(Ok(1))
        ));
        assert!(matches!(
            poll(pin!(payload.read_chunk(NonZeroUsize::MIN))),
            Poll::Ready(Err(ReadRequestStreamError::Failed))
        ));
        assert_eq!(stop_code(&mut peer), Some(H3_DATAGRAM_ERROR));
        assert!(reader.into_stream().is_none());
    }
}

#[test]
fn a_waiting_frame_payload_checks_the_abort_before_consuming_new_bytes() {
    use common::poll;
    use hatate_connection::ReadRequestStreamError;
    use hatate_wire_datagram::H3_DATAGRAM_ERROR;
    use nitori_io::prelude::*;
    use std::{num::NonZeroUsize, pin::pin, sync::Arc, task::Poll};

    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server, get());
    assert_eq!(streams.client.send.http().id().get().get(), 0);
    let mut peer = streams.client.send.into_send_stream().unwrap();
    // A DATA header with one byte outstanding.
    write_raw(&mut peer, &[0, 1]);
    let Some(RequestStreamFrame::Data(mut payload)) = complete(
        &[&client, &server],
        streams.server.receive.next_frame::<Headers>(),
    )
    .unwrap() else {
        panic!("expected a DATA payload");
    };
    {
        let wake = Arc::new(common::Signal::default());
        let mut read = pin!(payload.read_chunk(NonZeroUsize::MIN));
        assert!(wake.poll(read.as_mut()).is_pending());
        client
            .layer
            .send_datagram(Bytes::from_static(b"\x00late"))
            .unwrap();
        // The byte is available once the datagram arrives. The pending call
        // must see the abort before it can return it.
        write_raw(&mut peer, b"x");
        settle(&client, &server);
        assert!(matches!(
            wake.poll(read.as_mut()),
            Poll::Ready(Err(ReadRequestStreamError::DatagramWithoutSemantics))
        ));
    }
    assert!(matches!(
        poll(pin!(payload.remaining_len())),
        Poll::Ready(Ok(1))
    ));
    assert_eq!(stop_code(&mut peer), Some(H3_DATAGRAM_ERROR));
    assert!(matches!(
        complete(
            &[&client, &server],
            streams.server.receive.next_frame::<Headers>()
        ),
        Err(ReadRequestStreamError::Failed)
    ));
}

#[test]
fn a_partial_data_header_cannot_delay_a_new_abort_on_either_read_path() {
    use common::poll;
    use hatate_connection::ReadRequestStreamError;
    use hatate_wire_datagram::H3_DATAGRAM_ERROR;
    use nitori_io::prelude::*;
    use std::{num::NonZeroUsize, pin::pin, task::Poll};

    for resume_as_frames in [false, true] {
        let (client, server) = default_pair();
        let mut streams = request_streams(&client, &server, get());
        assert_eq!(streams.client.send.http().id().get().get(), 0);
        let mut reader = pin!(DataStreamReader::new(streams.server.receive));
        let mut peer = streams.client.send.into_send_stream().unwrap();
        // DATA, followed by the first byte of a two-byte Length.
        write_raw(&mut peer, &[0, 0x40]);
        {
            let mut data = reader.as_mut();
            assert!(poll(pin!(data.read_chunk_unpin(NonZeroUsize::MIN))).is_pending());
        }
        client
            .layer
            .send_datagram(Bytes::from_static(b"\x00late"))
            .unwrap();
        settle(&client, &server);

        let next = if resume_as_frames {
            poll(pin!(reader.as_mut().next_frame::<Headers>())).map_ok(drop)
        } else {
            let mut data = reader.as_mut();
            poll(pin!(data.read_chunk_unpin(NonZeroUsize::MIN))).map_ok(drop)
        };
        assert!(matches!(
            next,
            Poll::Ready(Err(ReadRequestStreamError::DatagramWithoutSemantics))
        ));
        assert_eq!(stop_code(&mut peer), Some(H3_DATAGRAM_ERROR));
    }
}

#[test]
fn an_explicit_stop_rules_out_a_declaration_and_preserves_the_backlog() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let req = request_streams(&client, &server, connect("/already-stopped"));
    let mut request = into_ends(req.server);
    let old = receiver_of(&mut request.receive);
    let queue = |payload| {
        client
            .layer
            .send_datagram(Bytes::from_static(payload))
            .unwrap()
    };
    queue(b"\x00before");
    settle(&client, &server);
    old.stop_receiving().unwrap();
    queue(b"\x00after");
    settle(&client, &server);
    drop(old);
    assert!(request.receive.is_exclusive());

    // The declaration leaves the backlog and the stop as they are.
    let mut request = into_ends(already_open(from_ends(request)));
    let mut receiver = receiver_of(&mut request.receive);
    assert_eq!(
        complete(&ends, receive(&mut receiver)),
        Ok(Some(Bytes::from_static(b"before")))
    );
    assert_eq!(complete(&ends, receive(&mut receiver)), Ok(None));
    let (mut reverse, _reader) = share_receiver(req.client.receive);
    send(
        &mut sender_of(&mut request.send),
        Bytes::from_static(b"reply"),
    )
    .unwrap();
    assert_eq!(
        complete(&ends, receive(&mut reverse)).unwrap(),
        Some(Bytes::from_static(b"reply"))
    );
}

#[test]
fn a_drain_rules_out_a_declaration_and_does_not_close_sending() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let req = request_streams(&client, &server, connect("/drained"));
    let request = into_ends(req.server);
    let queue = |payload| {
        client
            .layer
            .send_datagram(Bytes::from_static(payload))
            .unwrap()
    };
    queue(b"\x00old");
    settle(&client, &server);
    request.receive.drain().unwrap();
    let mut request = into_ends(already_open(from_ends(request)));
    queue(b"\x00late");
    settle(&client, &server);
    let mut receiver = receiver_of(&mut request.receive);
    assert_eq!(complete(&ends, receive(&mut receiver)), Ok(None));
    let (mut reverse, _reader) = share_receiver(req.client.receive);
    send(
        &mut sender_of(&mut request.send),
        Bytes::from_static(b"reply"),
    )
    .unwrap();
    assert_eq!(
        complete(&ends, receive(&mut reverse)),
        Ok(Some(Bytes::from_static(b"reply")))
    );
}

/// The application may answer for the datagrams before it declares the session.
/// That is no use of them, from either end.
#[test]
fn a_request_that_the_application_answers_for_can_still_be_declared() {
    use common::poll;
    use hatate_connection::Server;
    use hatate_connection_datagram::DatagramControlError;
    use std::{pin::pin, task::Poll};

    type Decision = fn(&common::Ends<Server>) -> Result<(), DatagramControlError>;
    let decisions: [Decision; 4] = [
        |ends| ends.receive.move_to_stream_queue(),
        |ends| ends.send.move_to_stream_queue(),
        |ends| ends.receive.disable_fallback(),
        |ends| ends.send.disable_fallback(),
    ];
    for decide in decisions {
        let (client, server) = default_pair();
        let req = request_streams(&client, &server, connect("/previous"));
        let request = into_ends(req.server);
        let (mut sender, _writer) = share_sender(req.client.send);
        send(&mut sender, Bytes::from_static(b"before")).unwrap();
        settle(&client, &server);
        decide(&request).unwrap();
        assert!(request.receive.is_exclusive());
        let mut wt = Session::declare(from_ends(request)).unwrap();
        assert_eq!(wt.state(), SessionState::Declared);
        let mut receiver = wt.datagram_receiver().clone();
        assert!(
            poll(pin!(receive(&mut receiver))).is_pending(),
            "a WT receiver could take an early datagram"
        );
        write_response(&[&client, &server], &mut wt, response(200));
        assert_eq!(
            poll(pin!(receive(&mut receiver))),
            Poll::Ready(Ok(Some(Bytes::from_static(b"before"))))
        );
    }
}

#[test]
fn closed_datagrams_leave_the_stream_but_no_datagrams_for_a_session() {
    let (client, server) = default_pair();
    let req = request_streams(&client, &server, connect("/no-datagrams"));
    let request = into_ends(req.server);
    request.send.close_datagrams().unwrap();
    assert!(request.receive.is_exclusive() && request.send.is_exclusive());
    let mut request = already_open(from_ends(request));
    complete(
        &[&client, &server],
        HeadersFrame(response(403)).encode_into(&mut request.send),
    )
    .unwrap();
    let next = request_streams(&client, &server, connect("/next"));
    let _next_session = Session::declare(next.server).unwrap();
}

#[test]
fn earlier_datagram_decisions_precede_external_copies_but_not_the_final_response() {
    for closed in [false, true] {
        let (client, server) = default_pair();
        let req = request_streams(&client, &server, connect_for("unlisted", "/still-shared"));
        let mut request = into_ends(req.server);
        let rx = receiver_of(&mut request.receive);
        let tx = sender_of(&mut request.send);
        if closed {
            request.receive.close_datagrams().unwrap();
        } else {
            request.receive.forbid_datagrams().unwrap();
        }
        let Err(DeclareSessionError::DatagramsDeclined { request, source }) =
            Session::declare(from_ends(request))
        else {
            panic!("the other copies cannot reverse this decision")
        };
        assert!(matches!(
            (closed, source),
            (false, DeclareDatagramError::WithoutSemantics { .. })
                | (true, DeclareDatagramError::AlreadyOpen)
        ));
        let request = into_ends(request);
        assert!(!request.receive.is_exclusive() && !request.send.is_exclusive());
        let mut request = from_ends(request);
        complete(
            &[&client, &server],
            HeadersFrame(response(403)).encode_into(&mut request.send),
        )
        .unwrap();
        assert!(matches!(
            Session::declare(request),
            Err(DeclareSessionError::FinalResponseReached { .. })
        ));
        drop((tx, rx));
    }
}
