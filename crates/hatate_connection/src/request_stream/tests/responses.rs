//! The entries of a protocol part that settles an exchange with its final
//! response.
use alloc::boxed::Box;
use core::{
    cell::Cell,
    pin::pin,
    task::{Context, Poll, Waker},
};

use hatate_wire::error_code::ErrorCode;
use nitori_codec::EncodeInto as _;
use nitori_driver::need::Ref;

use super::{
    frames::Refuses,
    tracked::{Connection, REASON, abort_with_the_final_response, request, run},
    writes::{outstanding, with_table},
    *,
};
use crate::{
    Client, ReadRequestStreamError, Server, WriteRequestStreamError,
    protocol::ContentField,
    request_stream::tests::received::{data_frame, response as received},
    request_stream::tests::written::{WriteError, response},
    state::LocalSide,
};

#[test]
fn the_final_response_is_settled_in_the_borrow_that_decodes_it() {
    let mut rig = Rig::new();
    let bytes = [
        received("103", &[("content-type", "a")]),
        received("200", &[("content-length", "2")]),
        data_frame(b"ok"),
    ]
    .concat();
    let (http, _peer) = rig.http_unread(Client, &bytes, &RequestRecord::new());
    let mut reader = http;
    let shared = rig.shared.clone();
    let settled = Cell::new(None);
    for expected in [None, Some((200, Some(ContentField::Length)))] {
        let read = read_response_with::<_, Shared, Headers, Ref<LocalSide>>(
            &mut reader,
            (),
            |_, status, content| {
                assert!(shared.try_borrow_mut().is_err());
                assert_eq!(settled.replace(Some((status.get(), content))), None);
            },
        );
        assert!(rig.run(read).unwrap().is_ok());
        assert_eq!(settled.get(), expected);
    }
    // The head is behind, and what follows is left to the reader.
    let read =
        read_response_with::<_, Shared, Headers, Ref<LocalSide>>(&mut reader, (), |_, _, _| {
            panic!("no response")
        });
    assert!(matches!(rig.run(read), Err(ReadRequestStreamError::Failed)));
    assert_eq!(
        rig.run(next(&mut reader)).unwrap(),
        Seen::Data(b"ok".to_vec())
    );
}

#[test]
fn a_final_response_is_settled_though_its_builder_fails() {
    let mut rig = Rig::new();
    let (http, _peer) = rig.http_unread(Client, &received("200", &[]), &RequestRecord::new());
    let mut reader = http;
    let mut settled = None;
    let read = read_response_with::<_, Shared, Refuses, Ref<LocalSide>>(
        &mut reader,
        (),
        |_, status, _| settled = Some(status.get()),
    );
    assert!(rig.run(read).unwrap().is_err());
    assert_eq!(settled, Some(200));
}

#[test]
fn a_response_for_which_a_part_aborts_the_request_is_not_settled() {
    let request = request(Client, &received("200", &[]), None);
    abort_with_the_final_response(&request.record);
    let mut reader = request.reader;
    let mut driver = request.driver;
    let read =
        read_response_with::<_, Connection, Headers, Ref<LocalSide>>(&mut reader, (), |_, _, _| {
            panic!("the request is aborted")
        });
    assert!(matches!(
        run(&mut driver, read),
        Err(ReadRequestStreamError::RequestAborted {
            source: crate::RequestAbortedError {
                reason: crate::protocol::RequestAbort::DatagramWithoutSemantics
            }
        })
    ));
    assert_eq!(request.peer.send.stopped(), Some(REASON.code()));
}

/// Why a protocol part does not prepare a response.
#[derive(Debug)]
enum Refusal {
    ByThePart,
    Write(WriteError),
}

impl From<WriteError> for Refusal {
    fn from(error: WriteError) -> Self {
        Self::Write(error)
    }
}

#[test]
fn a_final_response_that_the_part_refuses_leaves_the_writer_as_it_was() {
    let mut rig = Rig::new();
    let (http, peer) = rig.http_send(Server, &RequestRecord::new());
    let mut writer = http;
    let refused = writer.prepare_response(response(200, &[("x-a", "b")]), |status, fields| {
        assert_eq!((status.get(), fields.len()), (200, 1));
        Err(Refusal::ByThePart)
    });
    assert!(matches!(refused, Err(Refusal::ByThePart)));
    assert!(!writer.final_response_reached());

    // The rules of HTTP come before the part.
    let malformed = writer.prepare_response(response(200, &[("connection", "close")]), |_, _| {
        panic!("a malformed response")
    });
    assert!(matches!(
        malformed,
        Err(Refusal::Write(
            WriteRequestStreamError::ConnectionSpecificField { .. }
        ))
    ));

    // An informational response is not the part's concern.
    let informational = writer
        .prepare_response::<_, Refusal>(response(103, &[]), |_, _| panic!("not final"))
        .unwrap();
    assert_eq!(informational.final_status(), None);
    let written = rig.run(informational.encode().unwrap());
    assert!(written.complete());
    written.into_result().unwrap();
    assert!(!writer.past_head());
    assert_eq!(peer.take()[0], 0x01);
}

#[test]
fn a_prepared_response_is_written_while_the_connection_is_borrowed() {
    let mut rig = Rig::new();
    let (http, peer) = rig.http_send(Server, &RequestRecord::new());
    let mut writer = http;
    let checked = writer
        .prepare_response::<_, Refusal>(response(200, &[]), |_, _| Ok(()))
        .unwrap();
    assert_eq!(checked.final_status().unwrap().get(), 200);
    let encoded = checked.encode().unwrap();
    let written = {
        let _borrow = rig.shared.borrow_mut();
        let mut cx = Context::from_waker(Waker::noop());
        let Poll::Ready(written) = pin!(encoded).poll(&mut cx) else {
            panic!("the stream takes the head");
        };
        assert!(written.complete());
        written
    };
    written.into_result().unwrap();
    assert!(writer.past_head());
    assert_eq!(peer.take(), [0x01, 0x03, 0x00, 0x00, 0xd9]);
}

#[test]
fn a_prepared_response_dropped_before_its_first_octet_can_be_prepared_again() {
    let mut rig = Rig::new();
    let [_control, decoder] = with_table(&mut rig);
    let head = || response(200, &[("server", "a")]);
    // Another response has QPACK insert the line, which is acknowledged.
    let (http, _other) = rig.http_send(Server, &RequestRecord::new());
    let mut other = http;
    rig.run(HeadersFrame(head()).encode_into(&mut other))
        .unwrap();
    decoder.write(&[0x01]);
    rig.settle();
    rig.own.limit_next_write(0);
    let (http, peer) = rig.http_send(Server, &RequestRecord::new());
    let mut writer = http;
    {
        let checked = writer.prepare_response::<_, Refusal>(head(), |_, _| Ok(()));
        let mut encoded = Box::pin(checked.unwrap().encode().unwrap());
        assert!(rig.waits(&mut encoded));
        assert_eq!(outstanding(&rig), 1);
    }
    assert_eq!(outstanding(&rig), 0);
    peer.peer.grant_write(1);
    {
        let checked = writer.prepare_response::<_, Refusal>(head(), |_, _| Ok(()));
        let mut encoded = Box::pin(checked.unwrap().encode().unwrap());
        assert!(rig.waits(&mut encoded));
    }
    // The peer has an octet of the frame, and may get the section.
    assert_eq!(outstanding(&rig), 1);
    let again = writer.prepare_response::<_, Refusal>(head(), |_, _| Ok(()));
    assert!(matches!(
        again,
        Err(Refusal::Write(WriteRequestStreamError::Interrupted))
    ));
}

#[test]
fn an_abort_ends_a_prepared_response_and_is_reported_by_its_result() {
    let mut request = request(Server, &[], Some(0));
    let checked = request
        .writer
        .prepare_response::<_, WriteError>(response(200, &[]), |_, _| Ok(()))
        .unwrap();
    let mut encoded = Box::pin(checked.encode().unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(encoded.as_mut().poll(&mut cx).is_pending());
    request
        .record
        .abort_handle()
        .abort(crate::protocol::StreamSide::Send, REASON);
    tracked::abort_end(
        &request.shared,
        request.id,
        crate::protocol::StreamSide::Send,
    );
    let written = run(&mut request.driver, encoded);
    assert!(!written.complete());
    assert!(matches!(
        written.into_result(),
        Err(WriteRequestStreamError::RequestAborted {
            source: crate::RequestAbortedError {
                reason: crate::protocol::RequestAbort::DatagramWithoutSemantics
            }
        })
    ));
    assert_eq!(request.peer.receive.reset_code(), Some(REASON.code()));
}

#[test]
fn a_stopped_stream_fails_a_prepared_response() {
    let mut rig = Rig::new();
    let (http, mut peer) = rig.http_send(Server, &RequestRecord::new());
    let mut writer = http;
    crate::quic::StopSending::stop_sending(&mut peer.peer, ErrorCode::H3_REQUEST_CANCELLED);
    let checked = writer
        .prepare_response::<_, WriteError>(response(200, &[]), |_, _| Ok(()))
        .unwrap();
    let written = rig.run(checked.encode().unwrap());
    assert!(!written.complete());
    assert!(matches!(
        written.into_result(),
        Err(WriteRequestStreamError::Stream { .. })
    ));
}
