//! Requests that the application says have no datagram semantics.
use std::{fmt::Debug, pin::pin};

use bytes::Bytes;
use hatate_connection::{
    ReadRequestStreamError, RequestStreamRole, WriteRequestStreamError,
    error::{StreamReadError, StreamWriteError},
    quic::DatagramLayer as _,
    test_support::{MemoryReadError, MemoryWriteError},
};
use hatate_connection_datagram::{
    DatagramReceiver, DatagramSender, HttpDatagramControl as _, NoDatagramSemanticsError,
    SendHttpDatagramError,
};
use hatate_wire_datagram::H3_DATAGRAM_ERROR;

use super::{
    Datagrams, End, ErrorCode, Frame, ReadFailure, Receive, Shared, Streams, bytes, complete,
    default_pair, finish, poll, read_frame, read_to_end, receive, request_streams, response, send,
    settle, write_body, write_head,
};

/// Reads `end` until a read fails, and gives the code of the reset it
/// failed with: the frames before it may not be read, as the layer drops
/// what a reset stream had not delivered.
pub(super) fn reset_code_after_frames<R: RequestStreamRole>(
    client: &End<Datagrams>,
    server: &End<Datagrams>,
    end: &mut Receive<R>,
) -> ErrorCode {
    loop {
        match read_frame(client, server, end) {
            Ok(Some(Frame::Headers)) => {}
            other => return reset_code(other),
        }
    }
}

/// The code of the reset that a read failed with.
fn reset_code(read: Result<Option<Frame>, ReadFailure>) -> ErrorCode {
    match read {
        Err(ReadRequestStreamError::Stream {
            source:
                StreamReadError {
                    source: MemoryReadError::Reset { code },
                },
        }) => code,
        other => panic!("expected a reset stream, got {other:?}"),
    }
}

/// The code of the STOP_SENDING that a write failed with.
pub(super) fn stop_code<L: Debug, E: Debug>(
    written: Result<(), WriteRequestStreamError<MemoryWriteError, L, E>>,
) -> ErrorCode {
    match written {
        Err(WriteRequestStreamError::Stream {
            source:
                StreamWriteError {
                    source: MemoryWriteError::Stopped { code },
                },
        }) => code,
        other => panic!("expected a stopped stream, got {other:?}"),
    }
}

/// Neither `sender` nor `receiver` finds datagram semantics.
fn assert_none(
    client: &End<Datagrams>,
    server: &End<Datagrams>,
    sender: &mut DatagramSender<Shared<Datagrams>>,
    receiver: &mut DatagramReceiver<Shared<Datagrams>>,
) {
    assert_eq!(
        send(sender, Bytes::new()),
        Err(SendHttpDatagramError::WithoutSemantics {
            source: NoDatagramSemanticsError,
        })
    );
    assert_eq!(
        complete(client, server, receive(receiver)),
        Err(NoDatagramSemanticsError)
    );
}

#[test]
fn a_server_declining_early_datagrams_aborts_before_writing_the_response() {
    let (client, server) = default_pair();
    let Streams {
        mut client_receive,
        mut client_send,
        mut server_receive,
        mut server_send,
    } = request_streams(&client, &server);
    send(
        &mut client_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender(),
        Bytes::from_static(b"unwanted"),
    )
    .unwrap();
    settle(&client, &server);
    server_send
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    let written = write_head(&client, &server, &mut server_send, response(200));
    assert!(matches!(
        written,
        Err(WriteRequestStreamError::RequestAborted {
            source: hatate_connection::RequestAbortedError {
                reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
            }
        })
    ));
    // The response was not written: the client sees the reset.
    let read = read_frame(&client, &server, &mut client_receive);
    assert_eq!(reset_code(read), H3_DATAGRAM_ERROR);
    // The reader of the server stops the request at its next read.
    let read = read_frame(&client, &server, &mut server_receive);
    assert!(matches!(
        read,
        Err(ReadRequestStreamError::RequestAborted {
            source: hatate_connection::RequestAbortedError {
                reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
            }
        })
    ));
    settle(&client, &server);
    let written = write_body(&client, &server, &mut client_send, b"body");
    assert_eq!(stop_code(written), H3_DATAGRAM_ERROR);
}

#[test]
fn a_datagram_after_the_final_response_and_denial_aborts_the_next_operation() {
    let (client, server) = default_pair();
    let Streams {
        mut client_receive,
        mut client_send,
        server_receive: _server_receive,
        mut server_send,
    } = request_streams(&client, &server);
    write_head(&client, &server, &mut server_send, response(200)).unwrap();
    server_send
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    send(
        &mut client_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender(),
        Bytes::from_static(b"late"),
    )
    .unwrap();
    settle(&client, &server);
    let written = write_body(&client, &server, &mut server_send, b"body");
    assert!(matches!(
        written,
        Err(WriteRequestStreamError::RequestAborted {
            source: hatate_connection::RequestAbortedError {
                reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
            }
        })
    ));
    assert_eq!(
        reset_code_after_frames(&client, &server, &mut client_receive),
        H3_DATAGRAM_ERROR
    );
}

#[test]
fn the_client_can_read_both_response_heads_before_declining_early_datagrams() {
    let (client, server) = default_pair();
    let Streams {
        mut client_receive,
        mut client_send,
        mut server_receive,
        mut server_send,
    } = request_streams(&client, &server);
    send(
        &mut server_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender(),
        Bytes::from_static(b"unwanted"),
    )
    .unwrap();
    settle(&client, &server);
    // Neither response decides whether this request uses datagrams.
    write_head(&client, &server, &mut server_send, response(103)).unwrap();
    let read = read_frame(&client, &server, &mut client_receive);
    assert!(matches!(read, Ok(Some(Frame::Headers))));
    write_head(&client, &server, &mut server_send, response(200)).unwrap();
    let read = read_frame(&client, &server, &mut client_receive);
    assert!(matches!(read, Ok(Some(Frame::Headers))));
    client_receive
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    let read = read_frame(&client, &server, &mut client_receive);
    assert!(
        matches!(
            read,
            Err(ReadRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            })
        ),
        "{read:?}"
    );
    settle(&client, &server);
    let written = write_body(&client, &server, &mut server_send, b"body");
    assert_eq!(stop_code(written), H3_DATAGRAM_ERROR);
    // The writer of the client resets the request at its next operation.
    let written = write_body(&client, &server, &mut client_send, b"body");
    assert!(matches!(
        written,
        Err(WriteRequestStreamError::RequestAborted {
            source: hatate_connection::RequestAbortedError {
                reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
            }
        })
    ));
    assert_eq!(
        reset_code_after_frames(&client, &server, &mut server_receive),
        H3_DATAGRAM_ERROR
    );
}

#[test]
fn the_datagrams_of_a_request_are_not_used_after_it_was_judged_without_semantics() {
    let (client, server) = default_pair();
    let Streams {
        client_receive: _client_receive,
        client_send: _client_send,
        mut server_receive,
        mut server_send,
    } = request_streams(&client, &server);
    write_head(&client, &server, &mut server_send, response(200)).unwrap();
    let mut sender = server_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let mut receiver = server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    server_receive
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    assert_none(&client, &server, &mut sender, &mut receiver);
    assert_none(
        &client,
        &server,
        &mut server_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender(),
        &mut server_receive
            .part_mut::<hatate_connection_datagram::Part>()
            .share_receiver(),
    );
}

#[test]
fn a_request_whose_datagrams_are_used_is_not_aborted() {
    let (client, server) = default_pair();
    let Streams {
        client_receive: _client_receive,
        mut client_send,
        mut server_receive,
        mut server_send,
    } = request_streams(&client, &server);
    let mut receiver = server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    let mut sender = client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    assert!(poll(pin!(receive(&mut receiver))).is_pending());
    send(&mut sender, Bytes::from_static(b"before")).unwrap();
    settle(&client, &server);
    write_head(&client, &server, &mut server_send, response(200)).unwrap();
    send(&mut sender, Bytes::from_static(b"after")).unwrap();
    settle(&client, &server);
    write_body(&client, &server, &mut server_send, b"body").unwrap();
    for expected in [&b"before"[..], b"after"] {
        let received = complete(&client, &server, receive(&mut receiver))
            .unwrap()
            .unwrap();
        assert_eq!(bytes(received), expected);
    }
}

#[test]
fn a_server_can_use_queued_datagrams_after_its_final_response() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server);
    let mut sender = streams
        .client_send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let mut receiver = streams
        .server_receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();
    send(&mut sender, Bytes::from_static(b"before")).unwrap();
    settle(&client, &server);
    write_head(&client, &server, &mut streams.server_send, response(200)).unwrap();
    send(&mut sender, Bytes::from_static(b"after")).unwrap();
    settle(&client, &server);
    for expected in [b"before".as_slice(), b"after"] {
        let received = complete(&client, &server, receive(&mut receiver))
            .unwrap()
            .unwrap();
        assert_eq!(bytes(received), expected);
    }
}

#[test]
fn a_judged_request_sends_and_receives_nothing_while_its_ends_are_held() {
    let (client, server) = default_pair();
    let Streams {
        client_receive: _client_receive,
        mut client_send,
        mut server_receive,
        mut server_send,
    } = request_streams(&client, &server);
    send(
        &mut client_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender(),
        Bytes::from_static(b"unwanted"),
    )
    .unwrap();
    settle(&client, &server);
    finish(client_send);
    // The datagram arrived before FIN. Declining after FIN still aborts
    // the open sending side when the server tries to write the response.
    read_to_end(&client, &server, &mut server_receive);
    server_send
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    let written = write_head(&client, &server, &mut server_send, response(200));
    assert!(matches!(
        written,
        Err(WriteRequestStreamError::RequestAborted {
            source: hatate_connection::RequestAbortedError {
                reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
            }
        })
    ));
    assert_none(
        &client,
        &server,
        &mut server_send
            .part_mut::<hatate_connection_datagram::Part>()
            .share_sender(),
        &mut server_receive
            .part_mut::<hatate_connection_datagram::Part>()
            .share_receiver(),
    );
}

#[test]
fn a_server_that_finished_its_response_receives_nothing_while_its_receiving_end_is_held() {
    let (client, server) = default_pair();
    let Streams {
        client_receive: _client_receive,
        client_send,
        mut server_receive,
        mut server_send,
    } = request_streams(&client, &server);
    finish(client_send);
    read_to_end(&client, &server, &mut server_receive);
    write_head(&client, &server, &mut server_send, response(200)).unwrap();
    server_receive
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    finish(server_send);
    assert_eq!(
        complete(
            &client,
            &server,
            receive(
                &mut server_receive
                    .part_mut::<hatate_connection_datagram::Part>()
                    .share_receiver()
            )
        ),
        Err(NoDatagramSemanticsError)
    );
}

#[test]
fn a_client_that_read_its_response_receives_nothing_while_its_receiving_end_is_held() {
    let (client, server) = default_pair();
    let Streams {
        mut client_receive,
        client_send,
        server_receive: _server_receive,
        mut server_send,
    } = request_streams(&client, &server);
    finish(client_send);
    write_head(&client, &server, &mut server_send, response(200)).unwrap();
    finish(server_send);
    client_receive
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    read_to_end(&client, &server, &mut client_receive);
    assert_eq!(
        complete(
            &client,
            &server,
            receive(
                &mut client_receive
                    .part_mut::<hatate_connection_datagram::Part>()
                    .share_receiver()
            )
        ),
        Err(NoDatagramSemanticsError)
    );
}

#[test]
fn a_datagram_after_the_receiving_side_closed_is_dropped_without_aborting() {
    let (client, server) = default_pair();
    let Streams {
        mut client_receive,
        client_send,
        mut server_receive,
        mut server_send,
    } = request_streams(&client, &server);
    finish(client_send);
    read_to_end(&client, &server, &mut server_receive);
    write_head(&client, &server, &mut server_send, response(200)).unwrap();
    server_send
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    // The peer sends one for the stream 0 although the request has no
    // datagram semantics, after the server read the request to its end.
    client
        .layer
        .send_datagram(Bytes::from_static(&[0, b'x']))
        .unwrap();
    settle(&client, &server);
    write_body(&client, &server, &mut server_send, b"body").unwrap();
    finish(server_send);
    read_to_end(&client, &server, &mut client_receive);
}
