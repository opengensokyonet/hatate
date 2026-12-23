//! Declaration can take over only a request with no external datagram handles.
mod common;

use nitori_sync::IsExclusive;
use std::mem::swap;

use bytes::Bytes;
use common::{
    CLIENT_CONTROL, End, Locals, Request, Wt, bytes, complete, connect, default_pair, get,
    read_response, request_streams, reset_code, response, settle, stop_code, wire_connect,
    write_raw, write_response,
};
use hatate_connection::test_support::memory_layers;
use hatate_connection_datagram::{
    DatagramDecision, DatagramDeclaration, DatagramReceiveExt as _, DatagramSendExt as _,
};
use hatate_connection_extended_connect::RequestStreamFrame;
use hatate_connection_web_transport::{
    ClientRequirement, DeclareSessionError, Session, SessionState,
};
use hatate_wire::{Role, error_code::ErrorCode};

fn shared<R: hatate_connection::RequestStreamRole>(request: Request<Wt, R>) -> Request<Wt, R> {
    let id = request.send.id();
    let Err(DeclareSessionError::SharedRequest { request }) = Session::declare(request) else {
        panic!("expected the shared request back")
    };
    assert_eq!(request.send.id(), id);
    assert!(request.send.is_paired_with(&request.receive));
    request
}

#[test]
fn direct_and_reunited_handles_keep_the_queue_and_allow_an_immediate_retry() {
    for reunite in [false, true] {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        let mut streams = request_streams(&client, &server, connect("/session"));
        // Only the client sender and the server receiver have external users.
        let (sender, receiver) = if reunite {
            let send = streams.client.send.split_datagrams().unwrap();
            let receive = streams.server.receive.split_datagrams().unwrap();
            let sender = send.datagrams.clone();
            let receiver = receive.datagrams.clone();
            streams.client.send = send.stream.reunite(send.datagrams).unwrap();
            streams.server.receive = receive.stream.reunite(receive.datagrams).unwrap();
            (sender, receiver)
        } else {
            (
                streams.client.send.datagram_sender().unwrap(),
                streams.server.receive.datagram_receiver().unwrap(),
            )
        };
        sender.declare(DatagramDeclaration::Use).unwrap();
        receiver.declare(DatagramDeclaration::Use).unwrap();
        sender.send(Bytes::from_static(b"queued")).unwrap();
        settle(&client, &server);
        assert!(streams.client.receive.is_exclusive());
        assert!(!streams.client.send.is_exclusive());
        assert!(!streams.server.receive.is_exclusive());
        assert!(streams.server.send.is_exclusive());
        let local = shared(streams.client);
        let remote = shared(streams.server);
        sender.send(Bytes::from_static(b"after")).unwrap();
        for expected in [b"queued".as_slice(), b"after"] {
            let received = complete(&ends, receiver.receive()).unwrap().unwrap();
            assert_eq!(bytes(received), expected);
        }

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
    }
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
            request.receive.next_frame::<RequestStreamFrame<_>>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));

    let sender = request.send.datagram_sender().unwrap();
    let request = shared(request);
    assert_eq!(raw.send.stopped(), None);
    assert_eq!(raw.receive.reset_code(), None);
    drop(sender);
    let Err(DeclareSessionError::SettingsPending { request }) = Session::declare(request) else {
        panic!("expected to wait for SETTINGS")
    };

    let control = peer.open_unidirectional();
    control.write(&CLIENT_CONTROL);
    complete(&[&server], server.handle.peer_settings(|_| ())).unwrap();
    let sender = request.send.datagram_sender().unwrap();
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
    let receiver = second.server.receive.datagram_receiver().unwrap();
    let mut request = shared(second.server);
    let ends = [&client, &server];
    complete(&ends, request.send.write_headers(response(103))).unwrap();
    assert!(matches!(
        complete(
            &ends,
            second.client.receive.next_frame::<RequestStreamFrame<_>>()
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
        second.client.receive.next_frame::<RequestStreamFrame<_>>(),
    );
    assert_eq!(reset_code(read), ErrorCode::H3_REQUEST_REJECTED);
    assert_eq!(active.state(), SessionState::Declared);
}

#[test]
fn a_final_response_already_read_takes_precedence_over_a_shared_receiver() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server, connect("/late"));
    let receiver = streams.client.receive.datagram_receiver().unwrap();
    let ends = [&client, &server];
    complete(&ends, streams.server.send.write_headers(response(404))).unwrap();
    assert!(matches!(
        complete(
            &ends,
            streams.client.receive.next_frame::<RequestStreamFrame<_>>()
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
    let sender = first.client.send.datagram_sender().unwrap();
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
        if use_sender {
            req.server
                .send
                .datagram_sender()
                .unwrap()
                .declare(DatagramDeclaration::WithoutSemantics)
                .unwrap();
        } else {
            req.server
                .receive
                .datagram_receiver()
                .unwrap()
                .declare(DatagramDeclaration::WithoutSemantics)
                .unwrap();
        }
        assert!(req.server.receive.is_exclusive());
        assert!(req.server.send.is_exclusive());
        let Err(DeclareSessionError::DatagramsDeclined {
            source,
            mut request,
        }) = Session::declare(req.server)
        else {
            panic!("the session should report the datagram decision, not a final response")
        };
        assert_eq!(
            source,
            hatate_connection_datagram::NoDatagramSemanticsError.into()
        );
        assert!(request.receive.is_exclusive() && request.send.is_exclusive());
        // No data was sent on this request. It can still carry an ordinary response.
        complete(
            &[&client, &server],
            request.send.write_headers(response(403)),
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
            let rx = streams.server.receive.datagram_receiver().unwrap();
            let tx = streams.client.send.datagram_sender().unwrap();
            tx.declare(DatagramDeclaration::Use).unwrap();
            let payload = if wait_for_header {
                b"a".as_slice()
            } else {
                b"ab".as_slice()
            };
            complete(&ends, streams.client.send.write_data(payload)).unwrap();
            let mut reader = pin!(streams.server.receive.into_data_stream_reader());
            let mut data = reader.as_mut().data_stream();
            let first = complete(&ends, data.read_chunk_unpin(NonZeroUsize::MIN))
                .unwrap()
                .unwrap();
            assert_eq!(bytes(first.chunk), b"a");
            if wait_for_header {
                // The next operation resumes the cancelled header read,
                // with no further stream bytes available.
                assert!(poll(pin!(data.read_chunk_unpin(NonZeroUsize::MIN))).is_pending());
            }

            rx.declare(DatagramDeclaration::WithoutSemantics).unwrap();
            tx.send(Bytes::from_static(b"no semantics")).unwrap();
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
            let Err(WriteRequestStreamError::Stream { source }) =
                complete(&ends, streams.client.send.write_data(b"more".as_slice()))
            else {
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
    use hatate_wire::{error_code::ErrorCodeOf as _, frame::payload::PayloadError};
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
        let rx = streams.server.receive.datagram_receiver().unwrap();
        let tx = streams.client.send.datagram_sender().unwrap();
        tx.declare(DatagramDeclaration::Use).unwrap();
        complete(&ends, streams.client.send.write_data(b"ab".as_slice())).unwrap();
        let mut reader = streams.server.receive;
        let Some(RequestStreamFrame::Data(Data(mut payload))) =
            complete(&ends, reader.next_frame::<RequestStreamFrame<_>>()).unwrap()
        else {
            panic!("expected a DATA payload");
        };
        let first = complete(&ends, payload.read_chunk_unpin(NonZeroUsize::MIN))
            .unwrap()
            .unwrap();
        assert_eq!(bytes(first.chunk), b"a");

        rx.declare(DatagramDeclaration::WithoutSemantics).unwrap();
        tx.send(Bytes::from_static(b"no semantics")).unwrap();
        settle(&client, &server);
        let mut peer = streams.client.send.into_send_stream();
        let result = match op {
            Operation::Read => {
                let mut out = [0; 1];
                poll(pin!(payload.read_unpin(&mut out.as_mut_slice()))).map_ok(drop)
            }
            Operation::Chunk => {
                poll(pin!(payload.read_chunk_unpin(NonZeroUsize::MIN))).map_ok(drop)
            }
            Operation::Skip => poll(pin!(payload.skip_unpin(1usize))).map_ok(drop),
        };
        assert!(
            matches!(&result, Poll::Ready(Err(error)) if error.error_code() == Some(H3_DATAGRAM_ERROR)),
            "{op:?}: {result:?}"
        );
        assert!(matches!(
            result,
            Poll::Ready(Err(PayloadError::Host {
                source: ReadRequestStreamError::DatagramWithoutSemantics,
            }))
        ));
        assert_eq!(payload.remaining(), 1);
        assert!(matches!(
            poll(pin!(payload.read_chunk_unpin(NonZeroUsize::MIN))),
            Poll::Ready(Err(PayloadError::Failed))
        ));
        assert_eq!(stop_code(&mut peer), Some(H3_DATAGRAM_ERROR));
        assert!(reader.into_stream().is_none());
    }
}

#[test]
fn a_waiting_frame_payload_checks_the_abort_before_consuming_new_bytes() {
    use hatate_connection::{Data, ReadRequestStreamError, quic::DatagramLayer as _};
    use hatate_wire::frame::payload::PayloadError;
    use hatate_wire_datagram::H3_DATAGRAM_ERROR;
    use nitori_io::prelude::*;
    use std::{num::NonZeroUsize, pin::pin, sync::Arc, task::Poll};

    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server, get());
    let rx = streams.server.receive.datagram_receiver().unwrap();
    assert_eq!(streams.client.send.id().get().get(), 0);
    let mut peer = streams.client.send.into_send_stream();
    // A DATA header with one byte outstanding.
    write_raw(&mut peer, &[0, 1]);
    let Some(RequestStreamFrame::Data(Data(mut payload))) = complete(
        &[&client, &server],
        streams.server.receive.next_frame::<RequestStreamFrame<_>>(),
    )
    .unwrap() else {
        panic!("expected a DATA payload");
    };
    {
        let wake = Arc::new(common::Signal::default());
        let mut read = pin!(payload.read_chunk_unpin(NonZeroUsize::MIN));
        assert!(wake.poll(read.as_mut()).is_pending());
        rx.declare(DatagramDeclaration::WithoutSemantics).unwrap();
        client
            .layer
            .send_datagram(Bytes::from_static(b"\x00late"))
            .unwrap();
        // The byte is available once the datagram arrives. The pending call
        // must see the abort before it can return it.
        write_raw(&mut peer, b"x");
        wake.take();
        settle(&client, &server);
        assert!(wake.take());
        assert!(matches!(
            wake.poll(read.as_mut()),
            Poll::Ready(Err(PayloadError::Host {
                source: ReadRequestStreamError::DatagramWithoutSemantics
            }))
        ));
    }
    assert_eq!(payload.remaining(), 1);
    assert_eq!(stop_code(&mut peer), Some(H3_DATAGRAM_ERROR));
    assert!(matches!(
        complete(
            &[&client, &server],
            streams.server.receive.next_frame::<RequestStreamFrame<_>>()
        ),
        Err(ReadRequestStreamError::Failed)
    ));
}

#[test]
fn a_partial_data_header_cannot_delay_a_new_abort_on_either_read_path() {
    use common::poll;
    use hatate_connection::{ReadRequestStreamError, quic::DatagramLayer as _};
    use hatate_wire_datagram::H3_DATAGRAM_ERROR;
    use nitori_io::prelude::*;
    use std::{num::NonZeroUsize, pin::pin, task::Poll};

    for resume_as_frames in [false, true] {
        let (client, server) = default_pair();
        let streams = request_streams(&client, &server, get());
        assert_eq!(streams.client.send.id().get().get(), 0);
        let rx = streams.server.receive.datagram_receiver().unwrap();
        let mut reader = pin!(streams.server.receive.into_data_stream_reader());
        let mut peer = streams.client.send.into_send_stream();
        // DATA, followed by the first byte of a two-byte Length.
        write_raw(&mut peer, &[0, 0x40]);
        {
            let mut data = reader.as_mut().data_stream();
            assert!(poll(pin!(data.read_chunk_unpin(NonZeroUsize::MIN))).is_pending());
        }
        rx.declare(DatagramDeclaration::WithoutSemantics).unwrap();
        client
            .layer
            .send_datagram(Bytes::from_static(b"\x00late"))
            .unwrap();
        settle(&client, &server);

        let next = if resume_as_frames {
            poll(pin!(reader.as_mut().next_frame::<RequestStreamFrame<_>>())).map_ok(drop)
        } else {
            let mut data = reader.as_mut().data_stream();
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
fn taking_over_after_an_explicit_stop_preserves_the_backlog_and_the_stop() {
    use common::poll;
    use std::{pin::pin, task::Poll};
    let (client, server) = default_pair();
    let req = request_streams(&client, &server, connect("/already-stopped"));
    let old = req.server.receive.datagram_receiver().unwrap();
    old.declare(DatagramDeclaration::Use).unwrap();
    let peer = req.client.send.datagram_sender().unwrap();
    peer.declare(DatagramDeclaration::Use).unwrap();
    peer.send(Bytes::from_static(b"before")).unwrap();
    settle(&client, &server);
    old.stop_receiving().unwrap();
    peer.send(Bytes::from_static(b"after")).unwrap();
    settle(&client, &server);
    drop(old);
    assert!(req.server.receive.is_exclusive());

    // Under the policy being compared here the open HTTP request may
    // still become a session. Neither decision should consume the backlog.
    let mut session = Session::declare(req.server).unwrap();
    let rx = session.datagram_receiver().clone();
    let mut waiting = pin!(rx.receive());
    let held = poll(waiting.as_mut());
    assert!(held.is_pending(), "before release: {held:?}");
    write_response(&[&client, &server], &mut session, response(200));
    assert_eq!(
        poll(waiting),
        Poll::Ready(Ok(Some(Bytes::from_static(b"before"))))
    );
    peer.send(Bytes::from_static(b"late")).unwrap();
    settle(&client, &server);
    assert_eq!(poll(pin!(rx.receive())), Poll::Ready(Ok(None)));
    let reverse = req.client.receive.datagram_receiver().unwrap();
    session
        .datagram_sender()
        .send(Bytes::from_static(b"reply"))
        .unwrap();
    assert_eq!(
        complete(&[&client, &server], reverse.receive()).unwrap(),
        Some(Bytes::from_static(b"reply"))
    );
}

#[test]
fn taking_over_after_drain_does_not_restore_reception_or_close_sending() {
    let (client, server) = default_pair();
    let req = request_streams(&client, &server, connect("/drained"));
    let rx = req.server.receive.datagram_receiver().unwrap();
    let peer = req.client.send.datagram_sender().unwrap();
    peer.declare(DatagramDeclaration::Use).unwrap();
    peer.send(Bytes::from_static(b"old")).unwrap();
    settle(&client, &server);
    rx.declare(DatagramDeclaration::Use).unwrap();
    rx.drain().unwrap();
    drop(rx);
    let mut session = Session::declare(req.server).unwrap();
    write_response(&[&client, &server], &mut session, response(200));
    peer.send(Bytes::from_static(b"late")).unwrap();
    settle(&client, &server);
    let receiver = session.datagram_receiver();
    assert_eq!(complete(&[&client, &server], receiver.receive()), Ok(None));
    session
        .datagram_sender()
        .send(Bytes::from_static(b"reply"))
        .unwrap();
    assert_eq!(
        complete(
            &[&client, &server],
            req.client.receive.datagram_receiver().unwrap().receive()
        ),
        Ok(Some(Bytes::from_static(b"reply")))
    );
}

#[test]
fn a_previous_application_negotiation_cannot_expose_a_newly_declared_sessions_datagrams() {
    use common::poll;
    use std::{pin::pin, task::Poll};
    let (client, server) = default_pair();
    let req = request_streams(&client, &server, connect("/previous"));
    let sender = req.client.send.datagram_sender().unwrap();
    sender.declare(DatagramDeclaration::Use).unwrap();
    sender.send(Bytes::from_static(b"before")).unwrap();
    settle(&client, &server);
    let prior = req.server.receive.datagram_receiver().unwrap();
    prior.declare(DatagramDeclaration::Defer).unwrap();
    prior.clone().decide(DatagramDecision::Accept).unwrap();
    drop(prior);
    assert!(req.server.receive.is_exclusive());
    let mut wt = Session::declare(req.server).unwrap();
    assert_eq!(wt.state(), SessionState::Declared);
    let receiver = wt.datagram_receiver().clone();
    assert!(
        poll(pin!(receiver.receive())).is_pending(),
        "a WT receiver could take an early datagram"
    );
    write_response(&[&client, &server], &mut wt, response(200));
    assert_eq!(
        poll(pin!(receiver.receive())),
        Poll::Ready(Ok(Some(Bytes::from_static(b"before"))))
    );
}

#[test]
fn a_rejected_negotiation_leaves_the_stream_but_no_datagrams_for_a_session() {
    let (client, server) = default_pair();
    let req = request_streams(&client, &server, connect("/no-datagrams"));
    let rx = req.server.receive.datagram_receiver().unwrap();
    let tx = req.server.send.datagram_sender().unwrap();
    rx.declare(DatagramDeclaration::Defer).unwrap();
    tx.decide(DatagramDecision::Reject).unwrap();
    drop((rx, tx));
    assert!(req.server.receive.is_exclusive() && req.server.send.is_exclusive());
    let Err(DeclareSessionError::DatagramsDeclined {
        mut request,
        source: hatate_connection_datagram::TakeDatagramsError::Rejected { .. },
    }) = Session::declare(req.server)
    else {
        panic!("a rejected negotiation cannot provide a session with datagrams")
    };
    complete(
        &[&client, &server],
        request.send.write_headers(response(403)),
    )
    .unwrap();
    let next = request_streams(&client, &server, connect("/next"));
    let _next_session = Session::declare(next.server).unwrap();
}

#[test]
fn earlier_datagram_decisions_precede_external_copies_but_not_the_final_response() {
    use hatate_connection_datagram::TakeDatagramsError;
    for rejected in [false, true] {
        let (client, server) = default_pair();
        let req = request_streams(&client, &server, connect("/still-shared"));
        let rx = req.server.receive.datagram_receiver().unwrap();
        let tx = req.server.send.datagram_sender().unwrap();
        if rejected {
            tx.declare(DatagramDeclaration::Defer).unwrap();
            rx.decide(DatagramDecision::Reject).unwrap();
        } else {
            rx.declare(DatagramDeclaration::WithoutSemantics).unwrap();
        }
        let Err(DeclareSessionError::DatagramsDeclined {
            mut request,
            source,
        }) = Session::declare(req.server)
        else {
            panic!("the other copies cannot reverse this decision")
        };
        assert!(matches!(
            (rejected, source),
            (false, TakeDatagramsError::WithoutSemantics { .. })
                | (true, TakeDatagramsError::Rejected { .. })
        ));
        assert!(!request.receive.is_exclusive() && !request.send.is_exclusive());
        complete(
            &[&client, &server],
            request.send.write_headers(response(403)),
        )
        .unwrap();
        assert!(matches!(
            Session::declare(request),
            Err(DeclareSessionError::FinalResponseReached { .. })
        ));
        drop((tx, rx));
    }
}
