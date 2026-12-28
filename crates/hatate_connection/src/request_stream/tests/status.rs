//! What the components say of their message and of the request.
use hatate_wire::error_code::ErrorCode;
use iku_semantics::{method::Method, protocol::Protocol};
use nitori_codec::EncodeInto as _;

use super::{
    tracked::{Kept, REASON},
    *,
};
use crate::{
    Client, Server,
    protocol::{ContentField, StreamSide},
    request_record::{ExtendedConnectFacts, ExtendedConnectMarks, RequestFacts},
    request_stream::tests::received::{data_frame, get, response as received},
    request_stream::tests::written::{self as written, response},
};

#[test]
fn a_reader_is_past_the_head_once_it_read_the_final_response_or_can_read_no_more() {
    let mut rig = Rig::new();
    let record = RequestRecord::new();
    let bytes = [received("103", &[]), received("404", &[])].concat();
    let (http, _peer) = rig.http_unread(Client, &bytes, &record);
    let mut reader = http;
    for reached in [false, true] {
        rig.run(next(&mut reader)).unwrap();
        let http = &mut reader;
        assert_eq!(http.past_head(), reached);
        assert_eq!(record.final_response_reached(), reached);
    }

    let (http, _peer) = rig.http_unread(Server, &get(), &RequestRecord::new());
    let mut reader = http;
    assert!(!reader.past_head());
    reader.stop_in_place(ErrorCode::H3_REQUEST_REJECTED);
    assert!(reader.past_head());
}

#[test]
fn a_writer_is_past_the_head_once_it_wrote_all_of_it() {
    let mut rig = Rig::new();
    rig.own.limit_next_write(0);
    let record = RequestRecord::new();
    let (http, peer) = rig.http_send(Server, &record);
    let mut writer = http;
    {
        let mut write =
            alloc::boxed::Box::pin(HeadersFrame(response(200, &[])).encode_into(&mut writer));
        assert!(rig.waits(&mut write));
    }
    // Taken for writing, and not written.
    let http = &writer;
    assert!(http.final_response_reached());
    assert!(!http.past_head());
    peer.peer.grant_write(1000);
    rig.run(HeadersFrame(response(103, &[])).encode_into(&mut writer))
        .unwrap();
    assert!(!writer.past_head());
    rig.run(HeadersFrame(response(200, &[])).encode_into(&mut writer))
        .unwrap();
    assert!(writer.past_head());
}

#[test]
fn a_writer_is_abandoned_once_a_write_stopped_inside_a_frame() {
    use super::scripted::{Script, Then, ready, scripted};

    for (room, abandoned) in [(0, false), (1, true)] {
        let mut rig = Rig::new();
        rig.own.limit_next_write(room);
        let (http, _peer) = rig.http_send(Server, &RequestRecord::new());
        let mut writer = http;
        assert!(!writer.is_abandoned());
        {
            let mut write =
                alloc::boxed::Box::pin(HeadersFrame(response(103, &[])).encode_into(&mut writer));
            assert!(rig.waits(&mut write));
        }
        assert_eq!(writer.is_abandoned(), abandoned, "{room}");
    }
    for room in [0, 1] {
        let mut cut = scripted(Script::until(room, Then::TakesNothing));
        ready(HeadersFrame(response(103, &[])).encode_into(&mut cut.writer)).unwrap_err();
        assert!(cut.writer.is_abandoned(), "{room}");
    }
}

#[test]
fn a_reader_is_abandoned_once_a_read_stopped_inside_a_frame() {
    let first = received("103", &[]);
    for already_read in [&[][..], &first] {
        for begun in 0..first.len() {
            let mut rig = Rig::new();
            let bytes = [already_read, &first[..begun]].concat();
            let (mut http, peer) = rig.http_unread(Client, &bytes, &RequestRecord::new());
            if !already_read.is_empty() {
                rig.run(next(&mut http)).unwrap();
            }
            assert!(!http.is_abandoned());
            {
                let reader = &mut http;
                let mut read = alloc::boxed::Box::pin(next(reader));
                assert!(rig.waits(&mut read));
            }
            // Asking leaves the component as it is.
            for _ in 0..2 {
                assert_eq!(http.is_abandoned(), begun > 0, "{begun}");
            }
            peer.write(&first[begun..]);
            let read = rig.run(next(&mut http));
            assert_eq!(read.is_ok(), begun == 0, "{begun}");
        }
    }
}

fn extended_connect(marks: ExtendedConnectMarks) -> RequestFacts {
    RequestFacts::ExtendedConnect(ExtendedConnectFacts {
        protocol: Protocol::new(bytes::Bytes::from_static(b"websocket")).unwrap(),
        marks,
    })
}

#[test]
fn a_request_of_a_client_is_an_extended_connect_request_once_its_head_was_written() {
    let mut rig = Rig::new();
    let record = RequestRecord::new();
    let (http, _peer) = rig.http_send(Client, &record);
    // The head was encoded, and no more than a part of it written.
    record.note_request(&extended_connect(ExtendedConnectMarks {
        https: true,
        authority: false,
        content: Some(ContentField::Type),
    }));
    assert!(!http.request_head_written());
    assert!(!http.request_is_extended_connect());
    record.note_head_written();
    assert!(http.request_head_written());
    assert!(http.request_is_extended_connect());
    assert!(http.request_scheme_is_https());
    assert!(!http.request_has_authority());
    assert_eq!(http.request_content_field(), Some(ContentField::Type));

    let (http, _peer) = rig.http_send(Client, &RequestRecord::new());
    let mut writer = http;
    rig.run(HeadersFrame(written::get(&[])).encode_into(&mut writer))
        .unwrap();
    assert!(writer.request_head_written());
    assert!(!writer.request_is_extended_connect());
}

#[test]
fn a_request_of_a_server_is_known_once_its_head_was_read() {
    let mut rig = Rig::new();
    let record = RequestRecord::new();
    let (http, _peer) = rig.http_send(Server, &record);
    assert!(!http.request_head_written());
    record.set(&Method::GET);
    assert!(http.request_head_written());
    assert!(!http.request_is_extended_connect());
    record.note_request(&extended_connect(ExtendedConnectMarks {
        https: false,
        authority: true,
        content: None,
    }));
    assert!(http.request_is_extended_connect());
    assert!(!http.request_scheme_is_https());
    assert!(http.request_has_authority());
    assert_eq!(http.request_content_field(), None);
}

#[test]
fn the_ends_of_one_request_are_a_pair() {
    let first = tracked::request(Server, &[], None);
    let other = tracked::request(Server, &[], None);
    let (reader, writer) = (first.reader, first.writer);
    assert!(writer.is_paired_with(&reader));
    // The first stream of each connection has the same identifier.
    assert_eq!(other.reader.id(), writer.id());
    assert!(!writer.is_paired_with(&other.reader));
    for connection in [writer.connection_handle(), reader.connection_handle()] {
        assert!(alloc::rc::Rc::ptr_eq(connection.shared(), &first.shared));
    }
}

#[test]
fn a_reader_gives_access_to_its_end_and_names_the_stream() {
    let mut rig = Rig::new();
    let bytes = [get(), data_frame(b"ab")].concat();
    let (http, peer) = rig.http_unread(Server, &bytes, &RequestRecord::new());
    let id = http.id();
    let mut reader = http;
    assert_eq!(reader.id(), id);
    assert!(!reader.past_head());
    {
        // What was read through the end is known to the reader.
        let borrowed = &mut reader;
        assert_eq!(borrowed.id(), id);
        rig.run(next(borrowed)).unwrap();
    }
    assert!(reader.past_head());
    let reader = reader.into_data_stream().unwrap();
    assert_eq!(reader.id(), id);
    assert_eq!(reader.get_ref().id(), id);

    let (http, _peer) = rig.http_unread(Server, &bytes, &RequestRecord::new());
    let other = http.id();
    assert_ne!(other, id);
    let mut http = http;
    http.stop_in_place(ErrorCode::H3_REQUEST_REJECTED);
    let reader = http;
    assert_eq!(reader.id(), other, "also when it reads no more");
    assert_eq!(peer.stopped(), None);
}

#[test]
fn a_writer_gives_access_to_its_end_and_names_the_stream() {
    let mut rig = Rig::new();
    let (http, _peer) = rig.http_send(Server, &RequestRecord::new());
    let id = http.id();
    let mut writer = http;
    assert_eq!(writer.id(), id);
    assert!(!writer.past_head());
    {
        let mut borrowed = &mut writer;
        assert_eq!(borrowed.id(), id);
        rig.run(HeadersFrame(response(200, &[])).encode_into(&mut borrowed))
            .unwrap();
    }
    assert!(writer.past_head());
    assert_eq!(writer.id(), id);
}

#[test]
fn the_handles_that_the_ends_give_a_part_abort_their_request() {
    let first = tracked::request(Server, &[], None);
    let handles = [
        first.reader.request_abort_handle::<Kept>(()),
        first.writer.request_abort_handle::<Kept>(()),
    ];
    for (handle, side) in handles.iter().zip([StreamSide::Send, StreamSide::Receive]) {
        handle.abort(side, REASON);
        assert!(first.record.abort_is_due(side));
    }
}
