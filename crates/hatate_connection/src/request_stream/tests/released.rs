//! Handing the stream out: when there is one to hand out, where it stands,
//! what the protocol parts are told, and which share of the end it is.
use alloc::{boxed::Box, vec};
use core::pin::{Pin, pin};

use hatate_wire::error_code::ErrorCode;
use nitori_call::OnReceiver;
use nitori_codec::EncodeInto as _;
use nitori_io::ReadChunkHostExt as _;
use nitori_sync::IsExclusive;

use super::{
    tracked::{Event, Form, REASON, abort_end, events, request, run},
    *,
};
use crate::{
    Client, ReleasedReceiveStream, Server,
    protocol::StreamSide,
    quic::ResetStream as _,
    request_stream::tests::received::{data_frame, get, headers_frame},
    request_stream::tests::written::{self as written},
};

/// The first octets of a frame that is skipped, reserved or of an unknown
/// type, with one octet of its payload to come.
const SKIPPED: [[u8; 3]; 2] = [[0x21, 2, b'z'], [0x17, 2, b'z']];

type Bytes = Pin<Box<DataStreamReader<Receive<Server>>>>;

/// A reader past the head of a request, whose next read was dropped inside the
/// payload of `skipped`.
fn inside_a_skipped_frame(rig: &mut Rig, skipped: [u8; 3]) -> (Receive<Server>, MemorySendStream) {
    let bytes = [get(), skipped.to_vec()].concat();
    let (http, peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    let mut reader = http;
    rig.run(next(&mut reader)).unwrap();
    {
        let mut read = Box::pin(next(&mut reader));
        assert!(rig.waits(&mut read));
    }
    (reader, peer)
}

async fn read_bytes(reader: &mut Bytes) -> Result<Vec<u8>, ReadError> {
    let mut data = Vec::new();
    while let Some(segment) = reader.as_mut().read_chunk(most()).await? {
        let mut chunk = segment.chunk;
        data.extend(chunk.copy_to_bytes(chunk.remaining()));
    }
    Ok(data)
}

#[test]
fn a_read_of_frames_goes_on_after_one_dropped_in_a_skipped_frame() {
    for skipped in SKIPPED {
        let mut rig = Rig::new();
        let (mut reader, peer) = inside_a_skipped_frame(&mut rig, skipped);
        peer.write(b"z");
        peer.write(&data_frame(b"body"));
        peer.end();
        assert_eq!(
            rig.run(next(&mut reader)).unwrap(),
            Seen::Data(b"body".to_vec())
        );
        assert_eq!(rig.run(next(&mut reader)).unwrap(), Seen::End);
    }
}

#[test]
fn a_read_of_bytes_goes_on_after_one_dropped_in_a_skipped_frame() {
    for skipped in SKIPPED {
        let mut rig = Rig::new();
        let (mut rx, peer) = inside_a_skipped_frame(&mut rig, skipped);
        {
            let mut body = pin!(rx.data_stream().unwrap());
            let mut read = Box::pin(body.as_mut().read_chunk(most()));
            assert!(rig.waits(&mut read));
        }
        peer.write(b"z");
        peer.write(&data_frame(b"body"));
        // The same once more, after a read of frames through this reader.
        peer.write(&skipped);
        let body = rig
            .run(pin!(rx.data_stream().unwrap()).read_chunk(most()))
            .unwrap();
        assert_eq!(body.unwrap().chunk.as_ref(), b"body");
        {
            let mut read = Box::pin(next(&mut rx));
            assert!(rig.waits(&mut read));
        }
        peer.write(b"z");
        peer.write(&data_frame(b"more"));
        peer.end();
        let mut reader = Box::pin(rx.into_data_stream().unwrap());
        assert_eq!(rig.run(read_bytes(&mut reader)).unwrap(), b"more");
        assert_eq!(rig.run(read_bytes(&mut reader)).unwrap(), b"");
    }
}

#[test]
fn a_read_of_bytes_dropped_in_a_skipped_frame_goes_on() {
    for skipped in SKIPPED {
        let mut rig = Rig::new();
        let bytes = [get(), skipped.to_vec()].concat();
        let (http, peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
        let mut reader = http;
        rig.run(next(&mut reader)).unwrap();
        let mut reader = Box::pin(reader.into_data_stream().unwrap());
        {
            let mut read = Box::pin(read_bytes(&mut reader));
            assert!(rig.waits(&mut read));
        }
        peer.write(b"z");
        peer.write(&data_frame(b"body"));
        peer.end();
        assert_eq!(rig.run(read_bytes(&mut reader)).unwrap(), b"body");
    }
}

#[test]
fn a_stream_is_handed_out_inside_a_skipped_frame() {
    for skipped in SKIPPED {
        let mut rig = Rig::new();
        let (reader, peer) = inside_a_skipped_frame(&mut rig, skipped);
        let released = reader.into_stream();
        let Ok(ReleasedReceiveStream::Frames(mut frames)) = released else {
            panic!("the stream at a frame");
        };
        assert_eq!(frames.payload_remaining(), 1);
        peer.write(b"z");
        peer.write(&data_frame(b"body"));
        let frame = rig.run(frames.next_frame::<OnReceiver, _>());
        assert_eq!(frame.unwrap().unwrap().length().get().get(), 4);
        assert_eq!(peer.stopped(), None);
    }
}

#[test]
fn a_stream_inside_a_section_is_not_handed_out_and_is_cancelled_once() {
    let mut rig = Rig::new();
    let _peer = rig.open_peer();
    let decoder = rig.decoder_stream();
    decoder.read_available();
    // The section requires an insertion that never comes.
    let bytes = headers_frame(&[0x02, 0x00, 0x80]);
    let (http, peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    let mut reader = http;
    {
        let mut read = Box::pin(next(&mut reader));
        assert!(rig.waits(&mut read));
    }
    assert!(matches!(
        reader.into_stream(),
        Err(crate::IntoStreamError::Interrupted)
    ));
    rig.settle();
    assert_eq!(rig.blocked_streams(), 0);
    assert_eq!(decoder.read_available(), [0x40]);
    assert_eq!(peer.stopped(), Some(ErrorCode::H3_NO_ERROR));
}

/// Where a component is in its stream when it gives it up without its frames.
#[derive(Clone, Copy, Debug)]
enum Place {
    Unread,
    /// After the head of the request.
    AtFrame,
    /// A read was dropped inside the head of a frame.
    InHead,
    /// A read was dropped inside a field section.
    InSection,
    /// A DATA frame was given.
    InPayload,
}

#[test]
fn a_stream_is_given_up_without_its_frames_wherever_it_is() {
    for place in [
        Place::Unread,
        Place::AtFrame,
        Place::InHead,
        Place::InSection,
        Place::InPayload,
    ] {
        let mut rig = Rig::new();
        let _peer = rig.open_peer();
        let decoder = rig.decoder_stream();
        decoder.read_available();
        let bytes = match place {
            Place::Unread | Place::AtFrame => get(),
            Place::InHead => [get(), vec![0x00]].concat(),
            // The section requires an insertion that never comes.
            Place::InSection => headers_frame(&[0x02, 0x00, 0x80]),
            Place::InPayload => [get(), vec![0x00, 0x02, b'a']].concat(),
        };
        let record = RequestRecord::new();
        let (mut http, peer) = match place {
            Place::Unread => rig.http_unread(Server, &bytes, &record),
            _ => rig.http_receive(Server, &bytes, &record),
        };
        http.defer_stops();
        let reader = &mut http;
        if let Place::AtFrame | Place::InHead | Place::InPayload = place {
            rig.run(next(reader)).unwrap();
        }
        if let Place::InHead | Place::InSection = place {
            let mut read = Box::pin(next(reader));
            assert!(rig.waits(&mut read), "{place:?}");
        }
        if let Place::InPayload = place {
            let frame = rig.run(reader.next_frame::<Headers>()).unwrap();
            assert!(matches!(frame, Some(RequestStreamFrame::Data(_))));
        }

        let mut stream = http.into_unframed_stream().expect("the stream");
        rig.settle();
        // The peer's encoder is told that no section is read any more.
        assert_eq!(rig.blocked_streams(), 0, "{place:?}");
        assert_eq!(decoder.read_available(), [0x40], "{place:?}");
        assert_eq!(peer.stopped(), None, "{place:?}");
        peer.write(b"rest");
        peer.end();
        let mut read = Vec::new();
        while let Some(segment) = rig.run(stream.read_chunk_unpin(most())).unwrap() {
            read.extend_from_slice(&segment.chunk);
        }
        assert!(read.ends_with(b"rest"), "{place:?}: {read:?}");
        drop(stream);
        assert_eq!(peer.stopped(), None, "{place:?}");
    }
}

#[test]
fn a_component_without_a_stream_gives_none_and_keeps_the_code_of_its_read() {
    // The message ended, and a read failed.
    let malformed = [get(), headers_frame(&[0x00, 0x00, 0x21, b'A', 0x00])].concat();
    for (bytes, stopped) in [
        (get(), None),
        (malformed, Some(ErrorCode::H3_MESSAGE_ERROR)),
    ] {
        let mut rig = Rig::new();
        let (mut http, peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
        http.defer_stops();
        if stopped.is_none() {
            peer.end();
        }
        let reader = &mut http;
        rig.run(next(reader)).unwrap();
        let last = rig.run(next(reader));
        assert_eq!(last.is_err(), stopped.is_some(), "{last:?}");
        assert_eq!(peer.stopped(), None);
        assert!(http.into_unframed_stream().is_none());
        assert_eq!(peer.stopped(), stopped);
    }
}

#[test]
fn the_parts_are_told_of_a_request_whose_head_the_connection_does_not_learn() {
    // The side that sees the head of the request, before and after it does.
    let taken = request(Server, &get(), None);
    let stream = taken.reader.into_stream();
    assert_eq!(events(), [Event::HeadGivenUp]);
    drop(stream);
    assert_eq!(
        events(),
        [
            Event::SideClosed(StreamSide::Receive),
            Event::Released(StreamSide::Receive)
        ]
    );

    let mut read = request(Server, &get(), None);
    run(&mut read.driver, next(&mut read.reader)).unwrap();
    let stream = read.reader.into_stream();
    assert!(matches!(stream, Ok(ReleasedReceiveStream::Frames(_))));
    assert_eq!(events(), [Event::HeadSettled(Form::Ordinary)]);

    let taken = request(Client, &[], None);
    let stream = taken.writer.into_stream();
    assert_eq!(events(), [Event::HeadGivenUp]);
    drop(stream);
    assert_eq!(
        events(),
        [
            Event::SideClosed(StreamSide::Send),
            Event::Released(StreamSide::Send)
        ]
    );

    let mut sent = request(Client, &[], None);
    let head = HeadersFrame(written::get(&[])).encode_into(&mut sent.writer);
    run(&mut sent.driver, head).unwrap();
    let _stream = sent.writer.into_stream();
    assert_eq!(events(), [Event::HeadSettled(Form::Ordinary)]);

    // The other side never sees it.
    let (server, client) = (request(Server, &[], None), request(Client, &[], None));
    let streams = (server.writer.into_stream(), client.reader.into_stream());
    assert!(streams.1.is_ok());
    assert_eq!(events(), []);
}

#[test]
fn a_handed_stream_closes_its_side_once() {
    let taken = request(Server, &[], None);
    let mut stream = taken.writer.into_stream();
    stream.reset(ErrorCode::H3_REQUEST_REJECTED);
    assert_eq!(events(), [Event::SideClosed(StreamSide::Send)]);
    assert_eq!(
        taken.peer.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_REJECTED)
    );
    drop(stream);
    assert_eq!(events(), [Event::Released(StreamSide::Send)]);
}

#[test]
fn an_abort_that_is_due_leaves_no_stream_to_read_and_resets_the_one_to_write() {
    let aborted = request(Server, &get(), None);
    for side in [StreamSide::Receive, StreamSide::Send] {
        aborted.record.abort_handle().abort(side, REASON);
    }
    assert!(
        matches!(aborted.reader.into_stream(), Err(crate::IntoStreamError::RequestAborted{source}) if source.reason == REASON)
    );
    assert_eq!(aborted.peer.send.stopped(), Some(REASON.code()));
    drop(aborted.writer.into_stream());
    assert_eq!(aborted.peer.receive.reset_code(), Some(REASON.code()));
    assert!(!events().contains(&Event::HeadGivenUp));
}

#[test]
fn an_exclusive_end_of_the_layer_is_handed_out_where_no_part_aborts_requests() {
    let mut rig = Rig::new();
    let (http, _peer) = rig.http_unread(Server, &get(), &RequestRecord::new());
    let Ok(ReleasedReceiveStream::Unread(stream)) = http.into_stream() else {
        panic!("the stream");
    };
    assert!(stream.is_exclusive());
    let (http, _written) = rig.http_send(Server, &RequestRecord::new());
    let stream = http.into_stream();
    assert!(stream.is_exclusive());
}

/// The component answers for itself only. The connection keeps a share of the
/// ends here, so the ends of the layer would say that they are shared.
#[test]
fn an_end_is_exclusive_though_the_connection_keeps_a_share_of_its_stream() {
    let request = request(Server, &get(), None);
    let (receive, send) = (
        ReceiveEnd::<_, Server, _>::from_parts(nitori_driver::nitori_hetero::list::list![
            request.reader
        ]),
        SendEnd::<_, Server, _>::from_parts(nitori_driver::nitori_hetero::list::list![
            request.writer
        ]),
    );
    let (shared, id, peer) = (&request.shared, request.id, &request.peer);
    assert!(receive.is_exclusive());
    assert!(send.is_exclusive());

    // The connection has a share, with which it acts on the stream.
    abort_end(shared, id, StreamSide::Receive);
    assert_eq!(peer.send.stopped(), Some(REASON.code()));
    abort_end(shared, id, StreamSide::Send);
    assert_eq!(peer.receive.reset_code(), Some(REASON.code()));
}
