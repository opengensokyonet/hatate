//! Handing the stream out: when there is one to hand out, where it stands,
//! what the protocol parts are told, and which share of the end it is.
use alloc::{boxed::Box, vec};
use core::pin::{Pin, pin};

use hatate_wire::error_code::ErrorCode;
use nitori_call::OnReceiver;
use nitori_codec::EncodeInto as _;
use nitori_driver::id::False;
use nitori_io::ReadChunkHostExt as _;
use nitori_sync::IsExclusive;

use super::{
    tracked::{Event, Form, REASON, abort_end, events, request, run},
    *,
};
use crate::{
    Client, ConnectionDriver, ConnectionHandle, ReadRequestStreamError, ReleasedReceiveStream,
    Server, SharedConnection,
    protocol::StreamSide,
    quic::{ResetStream as _, StreamId},
    request_stream::tests::received::{data_frame, get, headers_frame},
    request_stream::tests::written::{self as written, response},
    stream_ends::{StreamEndCapabilities, StreamEndPart},
    unwinding::Steps,
};

/// The first octets of a frame that is skipped, reserved or of an unknown
/// type, with one octet of its payload to come.
const SKIPPED: [[u8; 3]; 2] = [[0x21, 2, b'z'], [0x17, 2, b'z']];

type Bytes = Pin<Box<DataStreamReader<Receive<Server>>>>;

/// A reader past the head of a request, whose next read was dropped inside the
/// payload of `skipped`.
fn inside_a_skipped_frame(
    rig: &mut Rig,
    skipped: [u8; 3],
) -> (RequestStreamReader<Receive<Server>>, MemorySendStream) {
    let bytes = [get(), skipped.to_vec()].concat();
    let (http, peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    let mut reader = RequestStreamReader::new(http);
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
        let (reader, peer) = inside_a_skipped_frame(&mut rig, skipped);
        let mut reader = Box::pin(DataStreamReader::new(reader));
        {
            let mut read = Box::pin(read_bytes(&mut reader));
            assert!(rig.waits(&mut read), "the frame has not ended");
        }
        peer.write(b"z");
        peer.write(&data_frame(b"body"));
        // The same once more, after a read of frames through this reader.
        peer.write(&skipped);
        let body = rig.run(reader.as_mut().read_chunk(most())).unwrap();
        assert_eq!(body.unwrap().chunk.as_ref(), b"body");
        {
            let mut read = Box::pin(async { next(reader.as_mut().frames().await?).await });
            assert!(rig.waits(&mut read));
        }
        peer.write(b"z");
        peer.write(&data_frame(b"more"));
        peer.end();
        assert_eq!(rig.run(read_bytes(&mut reader)).unwrap(), b"more");
        assert_eq!(rig.run(read_bytes(&mut reader)).unwrap(), b"");
        assert_eq!(
            rig.run(async { next(reader.as_mut().frames().await?).await })
                .unwrap(),
            Seen::End
        );
    }
}

#[test]
fn a_read_of_bytes_dropped_in_a_skipped_frame_goes_on() {
    for skipped in SKIPPED {
        let mut rig = Rig::new();
        let bytes = [get(), skipped.to_vec()].concat();
        let (http, peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
        let mut reader = RequestStreamReader::new(http);
        rig.run(next(&mut reader)).unwrap();
        let mut reader = Box::pin(DataStreamReader::new(reader));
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
    for (skipped, as_bytes) in SKIPPED.into_iter().zip([false, true]) {
        let mut rig = Rig::new();
        let (reader, peer) = inside_a_skipped_frame(&mut rig, skipped);
        let released = if as_bytes {
            pin!(DataStreamReader::new(reader)).take_stream()
        } else {
            reader.into_stream()
        };
        let Some(ReleasedReceiveStream::Frames(mut frames)) = released else {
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
    let mut reader = RequestStreamReader::new(http);
    {
        let mut read = Box::pin(next(&mut reader));
        assert!(rig.waits(&mut read));
    }
    assert!(reader.into_stream().is_none());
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
        let reader = &mut RequestStreamReader::new(&mut http);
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
        let reader = &mut RequestStreamReader::new(&mut http);
        rig.run(next(reader)).unwrap();
        let last = rig.run(next(reader));
        assert_eq!(last.is_err(), stopped.is_some(), "{last:?}");
        assert_eq!(peer.stopped(), None);
        assert!(http.into_unframed_stream().is_none());
        assert_eq!(peer.stopped(), stopped);
    }
}

#[test]
fn an_end_whose_stream_was_handed_out_through_a_borrow_fails() {
    let mut rig = Rig::new();
    let (mut http, peer) = rig.http_unread(Server, &get(), &RequestRecord::new());
    let stream = RequestStreamReader::new(&mut http).into_stream();
    assert!(matches!(stream, Some(ReleasedReceiveStream::Unread(_))));
    assert!(matches!(
        rig.run(next(&mut RequestStreamReader::new(&mut http))),
        Err(ReadRequestStreamError::Failed)
    ));
    assert!(RequestStreamReader::new(&mut http).into_stream().is_none());
    drop(http);
    assert_eq!(peer.stopped(), None);

    let (mut http, written) = rig.http_send(Server, &RequestRecord::new());
    let stream = RequestStreamWriter::new(&mut http).into_send_stream();
    assert!(stream.is_some());
    let mut writer = RequestStreamWriter::new(&mut http);
    assert!(
        rig.run(HeadersFrame(response(200, &[])).encode_into(&mut writer))
            .is_err()
    );
    assert!(writer.into_send_stream().is_none());
    drop(http);
    // The stream is the application's, and is not reset with the component.
    assert_eq!(written.peer.reset_code(), None);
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
    assert!(matches!(stream, Some(ReleasedReceiveStream::Frames(_))));
    assert_eq!(events(), [Event::HeadSettled(Form::Ordinary)]);

    let taken = request(Client, &[], None);
    let stream = taken.writer.into_send_stream();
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
    let stream = sent.writer.into_send_stream();
    assert!(stream.is_some());
    assert_eq!(events(), [Event::HeadSettled(Form::Ordinary)]);

    // The other side never sees it.
    let (server, client) = (request(Server, &[], None), request(Client, &[], None));
    let streams = (
        server.writer.into_send_stream(),
        client.reader.into_stream(),
    );
    assert!(streams.0.is_some() && streams.1.is_some());
    assert_eq!(events(), []);
}

#[test]
fn a_handed_stream_closes_its_side_once() {
    let taken = request(Server, &[], None);
    let mut stream = taken.writer.into_send_stream().expect("the stream");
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
    assert!(aborted.reader.into_stream().is_none());
    assert_eq!(aborted.peer.send.stopped(), Some(REASON.code()));
    assert!(aborted.writer.into_send_stream().is_some());
    assert_eq!(aborted.peer.receive.reset_code(), Some(REASON.code()));
    assert!(!events().contains(&Event::HeadGivenUp));
}

#[test]
fn an_exclusive_end_of_the_layer_is_handed_out_where_no_part_aborts_requests() {
    let mut rig = Rig::new();
    let (http, _peer) = rig.http_unread(Server, &get(), &RequestRecord::new());
    let Some(ReleasedReceiveStream::Unread(stream)) = RequestStreamReader::new(http).into_stream()
    else {
        panic!("the stream");
    };
    assert!(stream.is_exclusive());
    let (http, _written) = rig.http_send(Server, &RequestRecord::new());
    let stream = RequestStreamWriter::new(http).into_send_stream();
    assert!(stream.expect("the stream").is_exclusive());
}

/// A component that can have copies.
struct Copyable {
    exclusive: bool,
}

impl StreamEndCapabilities for Copyable {
    type ProvidesReceiveItem = False;
    type ProvidesSendItem = False;
    type HasConnection = False;
}

impl<S: SharedConnection> StreamEndPart<S> for Copyable {
    type LocalDrop = ();

    fn connection(&self) -> Option<&ConnectionHandle<S>> {
        None
    }
    fn stream_id(&self) -> Option<StreamId> {
        None
    }
    fn is_exclusive(&self) -> bool {
        self.exclusive
    }
    fn needs_driver(&mut self) -> bool {
        false
    }
    fn prepare_in_driver(&mut self, _: Option<&mut ConnectionDriver<S::Composition>>, (): &mut ()) {
    }
    fn finish_outside_driver((): (), _: &mut Steps) {}
}

#[test]
fn an_end_is_exclusive_if_all_its_components_are() {
    let mut rig = Rig::new();
    for exclusive in [true, false] {
        let (http, _peer) = rig.http_receive(Server, &get(), &RequestRecord::new());
        let parts = List2(http, Copyable { exclusive }, List0);
        let end = ReceiveEnd::<_, Server, _>::from_parts(parts);
        assert_eq!(end.is_exclusive(), exclusive);
        let (http, _peer) = rig.http_send(Server, &RequestRecord::new());
        let parts = List2(http, Copyable { exclusive }, List0);
        let end = SendEnd::<_, Server, _>::from_parts(parts);
        assert_eq!(end.is_exclusive(), exclusive);
    }
}

/// The component answers for itself only. The connection keeps a share of the
/// ends here, so the ends of the layer would say that they are shared.
#[test]
fn an_end_is_exclusive_though_the_connection_keeps_a_share_of_its_stream() {
    let request = request(Server, &get(), None);
    let (receive, send) = (request.reader.into_inner(), request.writer.into_inner());
    let (shared, id, peer) = (&request.shared, request.id, &request.peer);
    assert!(receive.is_exclusive());
    assert!(send.is_exclusive());

    // The connection has a share, with which it acts on the stream.
    abort_end(shared, id, StreamSide::Receive);
    assert_eq!(peer.send.stopped(), Some(REASON.code()));
    abort_end(shared, id, StreamSide::Send);
    assert_eq!(peer.receive.reset_code(), Some(REASON.code()));
}
