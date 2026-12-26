//! Decoding the frames of a stream.
use alloc::{boxed::Box, vec};
use core::pin::pin;

use hatate_wire::error_code::ErrorCode;
use iku_semantics::field::{FieldLine, WithIndexing};
use iku_uri::Authority;
use nitori_codec::DecodeFrom as _;
use nitori_io::{ReadChunkHostExt as _, SkipExt as _};

use super::*;
use crate::{
    BuildHeaders, Client, PseudoHeaders, ReadRequestStreamError, Server,
    request_stream::tests::received::{
        CAPACITY_220, data_frame, frame, get, headers_frame, poll, request_with, response, trailers,
    },
};

/// A builder that refuses every section, at its first line or its end.
#[derive(Debug)]
pub(super) struct Refuses;

impl BuildHeaders for Refuses {
    type Output = ();
    type Error = Refuses;

    fn begin(_: PseudoHeaders) -> Result<Self, Refuses> {
        Ok(Self)
    }
    fn push(&mut self, _: FieldLine) -> Result<(), Refuses> {
        Err(Self)
    }
    fn finish(self, _: Option<WithIndexing<Authority>>) -> Result<(), Refuses> {
        Err(self)
    }
}

fn message() -> Vec<u8> {
    [
        request_with(&[("content-length", "4")]),
        frame(0x21, b"reserved"),
        data_frame(b"ab"),
        data_frame(b"cd"),
        trailers(&[("x-t", "v")]),
        frame(0x21, b"last"),
    ]
    .concat()
}

/// Reads [`message`] through `reader`, and what follows it.
fn reads_the_message<E>(rig: &mut Rig, mut reader: RequestStreamReader<E>)
where
    E: HttpReceiveEnd<Family: LendHttpReceive<Connection = Shared>>,
{
    let Seen::Headers(head) = rig.run(next(&mut reader)).unwrap() else {
        panic!("the head");
    };
    assert!(matches!(head.pseudo, PseudoHeaders::Request(_)));
    assert_eq!(
        rig.run(next(&mut reader)).unwrap(),
        Seen::Data(b"ab".to_vec())
    );
    assert_eq!(
        rig.run(next(&mut reader)).unwrap(),
        Seen::Data(b"cd".to_vec())
    );
    let Seen::Headers(trailers) = rig.run(next(&mut reader)).unwrap() else {
        panic!("the trailers");
    };
    assert_eq!(trailers.pseudo, PseudoHeaders::Trailers);
    // Only a reserved frame is left before the end of the stream.
    assert_eq!(rig.run(next(&mut reader)).unwrap(), Seen::End);
    assert_eq!(rig.run(next(&mut reader)).unwrap(), Seen::End);
    rig.settle();
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn a_message_is_read_through_the_component_a_borrow_of_it_and_a_composed_end() {
    let mut rig = Rig::new();
    let record = RequestRecord::new();
    let (http, peer) = rig.http_receive(Server, &message(), &record);
    peer.end();
    reads_the_message(&mut rig, RequestStreamReader::new(http));
    assert_eq!(peer.stopped(), None);

    let (mut http, peer) = rig.http_receive(Server, &message(), &RequestRecord::new());
    peer.end();
    reads_the_message(&mut rig, RequestStreamReader::new(&mut http));

    let (http, peer) = rig.http_receive(Server, &message(), &RequestRecord::new());
    peer.end();
    reads_the_message(&mut rig, RequestStreamReader::new(composed_receive(http)));
}

#[test]
fn another_reader_of_the_end_goes_on_inside_a_frame() {
    let mut rig = Rig::new();
    let bytes = [
        get(),
        data_frame(b"abc"),
        data_frame(b"de"),
        data_frame(b"f"),
    ]
    .concat();
    let (http, _peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    let mut reader = RequestStreamReader::new(http);
    rig.run(next(&mut reader)).unwrap();
    {
        let Some(RequestStreamFrame::Data(mut payload)) =
            rig.run(reader.next_frame::<Headers>()).unwrap()
        else {
            panic!("the content");
        };
        assert_eq!(rig.run(payload.skip(1_u64)).unwrap(), Some(1));
    }
    let mut other = RequestStreamReader::new(reader.get_mut());
    assert_eq!(
        rig.run(next(&mut other)).unwrap(),
        Seen::Data(b"de".to_vec())
    );
    assert_eq!(
        rig.run(next(&mut reader)).unwrap(),
        Seen::Data(b"f".to_vec())
    );
}

#[test]
fn another_reader_of_the_end_reads_the_rest_of_a_frame() {
    let mut rig = Rig::new();
    let bytes = [get(), data_frame(b"abc"), data_frame(b"de")].concat();
    let (mut http, peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    peer.end();
    let mut reader = RequestStreamReader::new(&mut http);
    rig.run(next(&mut reader)).unwrap();
    let Some(RequestStreamFrame::Data(mut payload)) =
        rig.run(reader.next_frame::<Headers>()).unwrap()
    else {
        panic!("the content");
    };
    assert_eq!(rig.run(payload.skip(1_u64)).unwrap(), Some(1));

    let mut stream = pin!(DataStreamReader::new(RequestStreamReader::new(&mut http)));
    let mut rest = Vec::new();
    while let Some(segment) = rig.run(stream.as_mut().read_chunk(most())).unwrap() {
        let mut chunk = segment.chunk;
        rest.extend(chunk.copy_to_bytes(chunk.remaining()));
    }
    assert_eq!(rest, b"bcde");
}

#[test]
fn a_reader_held_by_value_comes_back_with_the_frame_and_at_the_end() {
    let mut rig = Rig::new();
    let bytes = [get(), data_frame(b"abc")].concat();
    let (http, peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    peer.end();
    let reader = RequestStreamReader::new(http);
    type Next<R> = NextFrame<FrameOf<Headers, R>, R>;
    let NextFrame::Frame(RequestStreamFrame::Headers(head)) =
        rig.run(Next::decode_from(reader)).unwrap()
    else {
        panic!("the head");
    };
    assert!(head.headers.is_ok());
    let Some(RequestStreamFrame::Data(mut payload)) = rig
        .run(Option::<FrameOf<Headers, _>>::decode_from(
            head.into_reader(),
        ))
        .unwrap()
    else {
        panic!("the content");
    };
    assert_eq!(payload.header().length.value.get().get(), 3);
    assert_eq!(rig.run(payload.skip(2_u64)).unwrap(), Some(2));
    // The octet that is left is skipped.
    let NextFrame::Ended(reader) = rig.run(Next::decode_from(payload.into_reader())).unwrap()
    else {
        panic!("the end");
    };
    drop(reader);
    assert_eq!(peer.stopped(), None);
}

#[test]
fn a_client_reads_the_first_frame_and_informational_responses() {
    let mut rig = Rig::new();
    let record = RequestRecord::new();
    let bytes = [
        frame(0x21, b"zz"),
        response("103", &[("link", "a")]),
        response("200", &[]),
        data_frame(b"ok"),
    ]
    .concat();
    let (http, peer) = rig.http_unread(Client, &[], &record);
    let mut reader = RequestStreamReader::new(composed_receive(http));
    {
        let mut read = Box::pin(next(&mut reader));
        assert!(rig.waits(&mut read));
    }
    // A read dropped before the first byte lost nothing.
    peer.write(&bytes);
    peer.end();
    for status in [103, 200] {
        let Seen::Headers(head) = rig.run(next(&mut reader)).unwrap() else {
            panic!("a response head");
        };
        let PseudoHeaders::Response(read) = head.pseudo else {
            panic!("a response");
        };
        assert_eq!(read.value.get(), status);
    }
    assert_eq!(
        rig.run(next(&mut reader)).unwrap(),
        Seen::Data(b"ok".to_vec())
    );
    assert_eq!(rig.run(next(&mut reader)).unwrap(), Seen::End);
}

#[test]
fn a_read_dropped_inside_the_first_head_abandons_the_reader() {
    let mut rig = Rig::new();
    // The Type of HEADERS, and not its Length.
    let (http, peer) = rig.http_unread(Client, &[0x01], &RequestRecord::new());
    let mut reader = RequestStreamReader::new(http);
    {
        let mut read = Box::pin(next(&mut reader));
        assert!(rig.waits(&mut read));
    }
    peer.write(&[0x00]);
    assert!(matches!(
        rig.run(next(&mut reader)),
        Err(ReadRequestStreamError::Interrupted)
    ));
    assert_eq!(peer.stopped(), Some(ErrorCode::H3_REQUEST_CANCELLED));
    assert!(matches!(
        rig.run(next(&mut reader)),
        Err(ReadRequestStreamError::Failed)
    ));
}

#[test]
fn a_read_dropped_inside_a_later_head_abandons_the_reader() {
    let mut rig = Rig::new();
    let bytes = [get(), vec![0x00]].concat();
    let (http, peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    let mut reader = RequestStreamReader::new(http);
    rig.run(next(&mut reader)).unwrap();
    {
        let mut read = Box::pin(next(&mut reader));
        assert!(rig.waits(&mut read));
    }
    peer.write(&[0x00]);
    assert!(matches!(
        rig.run(next(&mut reader)),
        Err(ReadRequestStreamError::Interrupted)
    ));
}

#[test]
fn a_stream_that_ends_before_the_head_is_incomplete() {
    let mut rig = Rig::new();
    for bytes in [vec![], response("103", &[])] {
        let (http, peer) = rig.http_unread(Client, &bytes, &RequestRecord::new());
        peer.end();
        let mut reader = RequestStreamReader::new(http);
        if !bytes.is_empty() {
            rig.run(next(&mut reader)).unwrap();
        }
        assert!(matches!(
            rig.run(next(&mut reader)),
            Err(ReadRequestStreamError::Incomplete)
        ));
    }
}

#[test]
fn a_builder_that_fails_consumes_the_frame_and_the_reader_goes_on() {
    let mut rig = Rig::new();
    let bytes = [get(), data_frame(b"ab")].concat();
    let (http, peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    peer.end();
    let mut reader = RequestStreamReader::new(http);
    let Some(RequestStreamFrame::Headers(received)) =
        rig.run(reader.next_frame::<Refuses>()).unwrap()
    else {
        panic!("the head");
    };
    assert!(matches!(received.headers, Err(Refuses)));
    let reader = received.into_reader();
    assert_eq!(rig.run(next(reader)).unwrap(), Seen::Data(b"ab".to_vec()));
}

#[test]
fn a_malformed_section_is_reported_before_the_failure_of_the_builder() {
    let mut rig = Rig::new();
    let bytes = request_with(&[("x-first", "a"), ("connection", "close")]);
    let (http, peer) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    let mut reader = RequestStreamReader::new(http);
    assert!(matches!(
        rig.run(reader.next_frame::<Refuses>()),
        Err(ReadRequestStreamError::Malformed { .. })
    ));
    assert_eq!(peer.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    // The section failed; it was not dropped in the middle.
    assert!(matches!(
        rig.run(next(&mut reader)),
        Err(ReadRequestStreamError::Failed)
    ));
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn a_section_waits_for_the_dynamic_table() {
    let mut rig = Rig::new();
    let peer = rig.open_peer();
    let trailer = headers_frame(&[0x02, 0x00, 0x80]);
    let bytes = [get(), trailer].concat();
    let (http, raw) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    raw.end();
    let mut reader = RequestStreamReader::new(composed_receive(http));
    rig.run(next(&mut reader)).unwrap();
    let mut read = Box::pin(next(&mut reader));
    assert!(rig.waits(&mut read));
    assert_eq!(rig.blocked_streams(), 1);
    peer.encoder.write(
        &[
            CAPACITY_220.to_vec(),
            vec![0x43, b'x', b'-', b't', 0x01, b'v'],
        ]
        .concat(),
    );
    let Seen::Headers(trailers) = rig.run(read).unwrap() else {
        panic!("the trailers");
    };
    assert_eq!(trailers.fields.len(), 1);
    assert_eq!(rig.blocked_streams(), 0);
}

#[test]
fn a_read_dropped_inside_a_section_cancels_it_with_the_next_read() {
    let mut rig = Rig::new();
    let _peer = rig.open_peer();
    let decoder = rig.decoder_stream();
    decoder.read_available();
    let bytes = headers_frame(&[0x02, 0x00, 0x80]);
    let (http, raw) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    let mut reader = RequestStreamReader::new(http);
    {
        let mut read = Box::pin(next(&mut reader));
        assert!(rig.waits(&mut read));
        assert!(poll(&mut read).is_pending());
    }
    assert!(matches!(
        rig.run(next(&mut reader)),
        Err(ReadRequestStreamError::Interrupted)
    ));
    rig.settle();
    assert_eq!(rig.blocked_streams(), 0);
    assert_eq!(decoder.read_available(), [0x40]);
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_NO_ERROR));
    assert!(matches!(
        rig.run(next(&mut reader)),
        Err(ReadRequestStreamError::Failed)
    ));
}

#[test]
fn a_component_dropped_after_a_read_inside_a_section_cancels_it_once() {
    let mut rig = Rig::new();
    let _peer = rig.open_peer();
    let decoder = rig.decoder_stream();
    decoder.read_available();
    let bytes = headers_frame(&[0x02, 0x00, 0x80]);
    let (http, raw) = rig.http_receive(Server, &bytes, &RequestRecord::new());
    let mut reader = RequestStreamReader::new(http);
    {
        let mut read = Box::pin(next(&mut reader));
        assert!(rig.waits(&mut read));
    }
    assert_eq!(rig.blocked_streams(), 1);
    drop(reader);
    rig.settle();
    assert_eq!(rig.blocked_streams(), 0);
    assert_eq!(decoder.read_available(), [0x40]);
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_NO_ERROR));
}
