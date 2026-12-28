//! Declaration can take over only a request with no external datagram handles.
mod common;

use std::mem::swap;

use bytes::Bytes;
use common::{
    CLIENT_CONTROL, End, Locals, Request, Wt, bytes, complete, connect, default_pair, get,
    read_response, receive, request_streams, reset_code, response, send, settle, stop_code,
    wire_connect, write_raw, write_response,
};
use hatate_connection::{
    Data, HeadersFrame, RequestStreamFrame, quic::DatagramLayer as _, test_support::memory_layers,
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

fn shared<R: hatate_connection::RequestStreamRole>(request: Request<Wt, R>) -> Request<Wt, R> {
    let id = request.send.id();
    let Err(DeclareSessionError::SharedRequest { request }) = Session::declare(request) else {
        panic!("expected the shared request back")
    };
    assert_eq!(request.send.id(), id);
    assert!(
        request
            .send
            .part::<hatate_connection::Http>()
            .is_paired_with(request.receive.part::<hatate_connection::Http>())
    );
    request
}

/// Declares a session on `request`, whose datagrams the application used
/// before, and gives the request back.
fn already_open<R: hatate_connection::RequestStreamRole>(
    request: Request<Wt, R>,
) -> Request<Wt, R> {
    let id = request.send.id();
    let Err(DeclareSessionError::DatagramsDeclined { request, source }) = Session::declare(request)
    else {
        panic!("expected the request back, whose datagrams were used")
    };
    assert_eq!(source, DeclareDatagramError::AlreadyOpen);
    assert_eq!(request.send.id(), id);
    assert!(
        request
            .send
            .part::<hatate_connection::Http>()
            .is_paired_with(request.receive.part::<hatate_connection::Http>())
    );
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
    let mut local = streams.client;
    let mut remote = streams.server;
    let sender = local
        .send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let receiver = remote
        .receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    queue(b"\x00queued");
    settle(&client, &server);
    assert!(local.receive.is_exclusive());
    assert!(!local.send.is_exclusive());
    assert!(!remote.receive.is_exclusive());
    assert!(remote.send.is_exclusive());
    let local = shared(local);
    let remote = shared(remote);
    queue(b"\x00after");
    settle(&client, &server);

    drop(sender);
    assert!(local.send.is_exclusive());
    let mut local = Session::declare(local).unwrap();
    drop(receiver);
    assert!(remote.receive.is_exclusive());
    let mut remote = Session::declare(remote).unwrap();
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
    let mut streams = request_streams(&client, &server, connect("/session"));
    let mut sender = streams
        .client
        .send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let mut receiver = streams
        .server
        .receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    send(&mut sender, Bytes::from_static(b"first")).unwrap();
    let received = complete(&ends, receive(&mut receiver)).unwrap().unwrap();
    assert_eq!(bytes(received), b"first");

    // The copies are still there, which is not what stands in the way.
    let local = already_open(streams.client);
    let remote = already_open(streams.server);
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
    let mut streams = request_streams(&client, &server, connect("/session"));
    let mut receiver = streams
        .server
        .receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    assert!(poll(pin!(receive(&mut receiver))).is_pending());
    drop(receiver);
    already_open(streams.server);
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
        complete(
            &[&server],
            request
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));

    let sender = request
        .send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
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
    let sender = request
        .send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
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
    let receiver = second
        .server
        .receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let mut request = shared(second.server);
    let ends = [&client, &server];
    complete(
        &ends,
        HeadersFrame(response(103)).encode_into(request.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    assert!(matches!(
        complete(
            &ends,
            second
                .client
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    drop(receiver);
    assert!(matches!(
        Session::declare(request),
        Err(DeclareSessionError::ExcessiveSession)
    ));
    let read = complete(
        &ends,
        second
            .client
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    assert_eq!(reset_code(read), ErrorCode::H3_REQUEST_REJECTED);
    assert_eq!(active.state(), SessionState::Declared);
}

#[test]
fn a_final_response_already_read_takes_precedence_over_a_shared_receiver() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server, connect("/late"));
    let receiver = streams
        .client
        .receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let ends = [&client, &server];
    complete(
        &ends,
        HeadersFrame(response(404))
            .encode_into(streams.server.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    assert!(matches!(
        complete(
            &ends,
            streams
                .client
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        ),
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
    let sender = first
        .client
        .send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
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
        let req = request_streams(&client, &server, connect("/denied"));
        let request = req.server;
        if use_sender {
            request
                .send
                .part::<hatate_connection_datagram::Part>()
                .forbid_datagrams()
                .unwrap();
        } else {
            request
                .receive
                .part::<hatate_connection_datagram::Part>()
                .forbid_datagrams()
                .unwrap();
        }
        assert!(request.receive.is_exclusive());
        assert!(request.send.is_exclusive());
        let Err(DeclareSessionError::DatagramsDeclined {
            source,
            mut request,
        }) = Session::declare(request)
        else {
            panic!("the session should report the datagram decision, not a final response")
        };
        assert_eq!(source, NoDatagramSemanticsError.into());
        assert!(request.receive.is_exclusive() && request.send.is_exclusive());
        // No data was sent on this request. It can still carry an ordinary response.
        complete(
            &[&client, &server],
            HeadersFrame(response(403))
                .encode_into(request.send.part_mut::<hatate_connection::Http>()),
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
            complete(
                &ends,
                Data(payload)
                    .encode_into(streams.client.send.part_mut::<hatate_connection::Http>()),
            )
            .unwrap();
            let mut reader = pin!(
                streams
                    .server
                    .receive
                    .take::<hatate_connection::Http>()
                    .value
                    .into_data_stream()
                    .unwrap()
            );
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
                    Poll::Ready(Err(ReadRequestStreamError::RequestAborted {
                        source: hatate_connection::RequestAbortedError {
                            reason:
                                hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                        }
                    }))
                ),
                "{op:?}, waiting for header {wait_for_header}: {result:?}"
            );
            let Err(WriteRequestStreamError::Stream { source }) = complete(
                &ends,
                Data(b"more".as_slice())
                    .encode_into(streams.client.send.part_mut::<hatate_connection::Http>()),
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
            Data(b"ab".as_slice())
                .encode_into(streams.client.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        let mut reader = streams.server.receive;
        let Some(RequestStreamFrame::Data(mut payload)) = complete(
            &ends,
            reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        )
        .unwrap() else {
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
        let mut peer = streams
            .client
            .send
            .take::<hatate_connection::Http>()
            .value
            .into_stream();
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
            Poll::Ready(Err(ReadRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            }))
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
        assert!(
            reader
                .take::<hatate_connection::Http>()
                .value
                .into_stream()
                .is_err()
        );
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
    assert_eq!(streams.client.send.id().get().get(), 0);
    let mut peer = streams
        .client
        .send
        .take::<hatate_connection::Http>()
        .value
        .into_stream();
    // A DATA header with one byte outstanding.
    write_raw(&mut peer, &[0, 1]);
    let Some(RequestStreamFrame::Data(mut payload)) = complete(
        &[&client, &server],
        streams
            .server
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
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
            Poll::Ready(Err(ReadRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            }))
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
            streams
                .server
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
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
        let streams = request_streams(&client, &server, get());
        assert_eq!(streams.client.send.id().get().get(), 0);
        let mut rx = streams
            .server
            .receive
            .take::<hatate_connection::Http>()
            .value;
        let mut reader = Box::pin(rx.data_stream().unwrap());
        let mut peer = streams
            .client
            .send
            .take::<hatate_connection::Http>()
            .value
            .into_stream();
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
            drop(reader);
            poll(pin!(rx.next_frame::<Headers>())).map_ok(drop)
        } else {
            let mut data = reader.as_mut();
            poll(pin!(data.read_chunk_unpin(NonZeroUsize::MIN))).map_ok(drop)
        };
        assert!(matches!(
            next,
            Poll::Ready(Err(ReadRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            }))
        ));
        assert_eq!(stop_code(&mut peer), Some(H3_DATAGRAM_ERROR));
    }
}

#[test]
fn an_explicit_stop_rules_out_a_declaration_and_preserves_the_backlog() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let mut req = request_streams(&client, &server, connect("/already-stopped"));
    let mut request = req.server;
    let old = request
        .receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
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
    let mut request = already_open(request);
    let mut receiver = request
        .receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    assert_eq!(
        complete(&ends, receive(&mut receiver)),
        Ok(Some(Bytes::from_static(b"before")))
    );
    assert_eq!(complete(&ends, receive(&mut receiver)), Ok(None));
    let mut reverse = req
        .client
        .receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    send(
        &mut request
            .send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender(),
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
    let mut req = request_streams(&client, &server, connect("/drained"));
    let request = req.server;
    let queue = |payload| {
        client
            .layer
            .send_datagram(Bytes::from_static(payload))
            .unwrap()
    };
    queue(b"\x00old");
    settle(&client, &server);
    request
        .receive
        .part::<hatate_connection_datagram::Part>()
        .drain()
        .unwrap();
    let mut request = already_open(request);
    queue(b"\x00late");
    settle(&client, &server);
    let mut receiver = request
        .receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    assert_eq!(complete(&ends, receive(&mut receiver)), Ok(None));
    let mut reverse = req
        .client
        .receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    send(
        &mut request
            .send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender(),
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

    type Decision = fn(&common::Request<common::Wt, Server>) -> Result<(), DatagramControlError>;
    let decisions: [Decision; 4] = [
        |ends| {
            ends.receive
                .part::<hatate_connection_datagram::Part>()
                .move_to_stream_queue()
        },
        |ends| {
            ends.send
                .part::<hatate_connection_datagram::Part>()
                .move_to_stream_queue()
        },
        |ends| {
            ends.receive
                .part::<hatate_connection_datagram::Part>()
                .disable_fallback()
        },
        |ends| {
            ends.send
                .part::<hatate_connection_datagram::Part>()
                .disable_fallback()
        },
    ];
    for decide in decisions {
        let (client, server) = default_pair();
        let mut req = request_streams(&client, &server, connect("/previous"));
        let request = req.server;
        let mut sender = req
            .client
            .send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender();
        send(&mut sender, Bytes::from_static(b"before")).unwrap();
        settle(&client, &server);
        decide(&request).unwrap();
        assert!(request.receive.is_exclusive());
        let mut wt = Session::declare(request).unwrap();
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
    let request = req.server;
    request
        .send
        .part::<hatate_connection_datagram::Part>()
        .close_datagrams()
        .unwrap();
    assert!(request.receive.is_exclusive() && request.send.is_exclusive());
    let mut request = already_open(request);
    complete(
        &[&client, &server],
        HeadersFrame(response(403)).encode_into(request.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    let next = request_streams(&client, &server, connect("/next"));
    let _next_session = Session::declare(next.server).unwrap();
}

#[test]
fn earlier_datagram_decisions_precede_external_copies_but_not_the_final_response() {
    for closed in [false, true] {
        let (client, server) = default_pair();
        let req = request_streams(&client, &server, connect("/still-shared"));
        let mut request = req.server;
        let rx = request
            .receive
            .part_mut::<hatate_connection_datagram::Part>()
            .share_receiver();
        let tx = request
            .send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender();
        if closed {
            request
                .receive
                .part::<hatate_connection_datagram::Part>()
                .close_datagrams()
                .unwrap();
        } else {
            request
                .receive
                .part::<hatate_connection_datagram::Part>()
                .forbid_datagrams()
                .unwrap();
        }
        let Err(DeclareSessionError::DatagramsDeclined {
            mut request,
            source,
        }) = Session::declare(request)
        else {
            panic!("the other copies cannot reverse this decision")
        };
        assert!(matches!(
            (closed, source),
            (false, DeclareDatagramError::WithoutSemantics { .. })
                | (true, DeclareDatagramError::AlreadyOpen)
        ));
        assert!(!request.receive.is_exclusive() && !request.send.is_exclusive());
        complete(
            &[&client, &server],
            HeadersFrame(response(403))
                .encode_into(request.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        assert!(matches!(
            Session::declare(request),
            Err(DeclareSessionError::FinalResponseReached { .. })
        ));
        drop((tx, rx));
    }
}
