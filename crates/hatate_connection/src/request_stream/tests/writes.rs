//! Encoding the frames of a message.
use alloc::{boxed::Box, vec};
use core::cell::Cell;

use bytes::{Bytes, BytesMut};
use hatate_wire::error_code::ErrorCode;
use iku_semantics::{
    field::{FieldIndexing, FieldName, FieldSection, FieldValue},
    head::RequestControlError,
    method::Method,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_call::{DirectAccess, IntoReceiverAccess};
use nitori_codec::{EncodeInto as _, staged::MapIo as _};
use nitori_io::calls::WriteAllExt as _;

use super::{next as read_frame, *};
use crate::{
    Client, FinishRequestStreamError, HeadersKind, PseudoHeaders, ReadRequestStreamError,
    RequestPseudoHeaders, Server, WriteRequestStreamError, frame,
    request_stream::tests::received::{data_frame, marked},
    request_stream::tests::written::{
        Told, WriteError, authority, connect, data, fields, get, response, standard, trailers,
    },
    test_support::MemoryWriteError,
};

mod checks;
mod data_frame_writer;
mod frames;
mod lifecycle;

type Writer<R> = Send<R>;

/// A writer on a stream that the test opened, and the ends that the peer has.
struct Opened<R: RequestStreamRole> {
    writer: Writer<R>,
    peer_receive: MemoryReceiveStream,
    /// The other direction, which stays open.
    _other: (MemorySendStream, MemoryReceiveStream),
}

impl<R: RequestStreamRole> Opened<R> {
    /// What the peer has read since it last did.
    fn written(&self) -> Vec<u8> {
        self.peer_receive.read_available()
    }
}

impl Rig {
    fn http_writer<R: RequestStreamRole>(&mut self, role: R) -> Opened<R> {
        let request = RequestRecord::new();
        if R::ROLE == hatate_wire::Role::Server {
            request.set(&Method::GET)
        }
        self.http_writer_sharing(role, request)
    }

    fn http_writer_sharing<R: RequestStreamRole>(
        &mut self,
        role: R,
        request: RequestRecord,
    ) -> Opened<R> {
        let (http, Written { peer, _other }) = self.http_send(role, &request);
        Opened {
            writer: http,
            peer_receive: peer,
            _other,
        }
    }
}

/// The frames of `bytes`, to the end of the stream.
fn read_back<R: RequestStreamRole>(rig: &mut Rig, role: R, bytes: &[u8]) -> Vec<Seen> {
    let (mut reader, peer) = rig.http_reader_on(role, bytes);
    peer.end();
    let mut seen = Vec::new();
    loop {
        match rig.run(read_frame(&mut reader)).unwrap() {
            Seen::End => return seen,
            frame => seen.push(frame),
        }
    }
}

#[test]
fn a_message_is_written_through_a_composed_end() {
    let mut rig = Rig::new();
    let (http, peer) = rig.http_send(Server, &RequestRecord::new());
    let mut writer = composed_send(http).into_only();
    writer.0.0.request.set(&Method::GET);
    rig.run(HeadersFrame(response(103, &[])).encode_into(&mut writer))
        .unwrap();
    rig.run(HeadersFrame(response(200, &[])).encode_into(&mut writer))
        .unwrap();
    peer.take();
    rig.run(Data(data(b"abc")).encode_into(&mut writer))
        .unwrap();
    assert_eq!(peer.take(), data_frame(b"abc"));

    let mut sink = rig
        .run(DataFrameHead { len: 5 }.encode_into(&mut writer))
        .unwrap();
    rig.run(sink.write_all(&b"de"[..], ())).unwrap();
    assert_eq!(sink.remaining(), 3);
    let mut sink = sink.finish().unwrap_err();
    rig.run(sink.write_all(&b"fgh"[..], ())).unwrap();
    assert!(sink.finish().is_ok());
    assert_eq!(peer.take(), data_frame(b"defgh"));

    // An empty frame is complete with its head.
    let sink = rig
        .run(DataFrameHead { len: 0 }.encode_into(&mut writer))
        .unwrap();
    assert!(sink.finish().is_ok());
    assert_eq!(peer.take(), [0x00, 0x00]);
    rig.run(HeadersFrame(trailers(&[("x-t", "v")])).encode_into(&mut writer))
        .unwrap();
    writer.finish().unwrap();
    assert!(peer.peer.finished());
    assert_eq!(peer.peer.reset_code(), None);
}

#[test]
fn what_breaks_the_order_of_a_message_is_not_written() {
    let mut rig = Rig::new();
    let (http, peer) = rig.http_send(Server, &RequestRecord::new());
    let mut writer = http;
    assert!(
        rig.run(Data(data(b"abc")).encode_into(&mut writer))
            .is_err()
    );
    assert!(
        rig.run(DataFrameHead { len: 1 }.encode_into(&mut writer))
            .is_err()
    );
    assert!(
        rig.run(HeadersFrame(trailers(&[])).encode_into(&mut writer))
            .is_err()
    );
    assert_eq!(peer.take(), []);
    // The writer goes on.
    rig.run(HeadersFrame(response(204, &[])).encode_into(&mut writer))
        .unwrap();
    writer.finish().unwrap();
}

#[test]
fn a_payload_becomes_an_access_before_the_order_is_checked() {
    /// Notes that it became an access.
    struct Noted<'a>(&'a Cell<bool>);

    impl IntoReceiverAccess for Noted<'_> {
        type Access = DirectAccess<&'static [u8]>;

        fn into_receiver_access(self) -> Self::Access {
            self.0.set(true);
            DirectAccess(b"abc")
        }
    }

    let mut rig = Rig::new();
    let (http, peer) = rig.http_send(Server, &RequestRecord::new());
    let mut writer = http;
    let converted = Cell::new(false);
    let written = rig.run(Data(Noted(&converted)).encode_into(&mut writer));
    assert!(
        matches!(written, Err(WriteRequestStreamError::DataBeforeHead)),
        "{written:?}"
    );
    assert!(converted.get());
    assert_eq!(peer.take(), []);
}

#[test]
fn a_payload_that_is_past_the_frame_or_missing_is_refused() {
    let mut rig = Rig::new();
    let (http, peer) = rig.http_send(Server, &RequestRecord::new());
    let mut writer = http;
    rig.run(HeadersFrame(response(200, &[])).encode_into(&mut writer))
        .unwrap();
    peer.take();
    {
        let mut sink = rig
            .run(DataFrameHead { len: 2 }.encode_into(&mut writer))
            .unwrap();
        assert!(rig.run(sink.write_all(&b"abc"[..], ())).is_err());
        assert_eq!(peer.take(), [0x00, 0x02]);
        rig.run(sink.write_all(&b"a"[..], ())).unwrap();
        // Dropped with an octet missing.
    }
    let error = rig
        .run(Data(data(b"x")).encode_into(&mut writer))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );
    assert!(matches!(
        writer.finish(),
        Err(FinishRequestStreamError::Interrupted)
    ));
    assert_eq!(peer.take(), b"a");
    assert_eq!(
        peer.peer.reset_code(),
        Some(ErrorCode::H3_REQUEST_CANCELLED)
    );
}

#[test]
fn a_sink_writes_nothing_into_a_frame_of_another_writer() {
    let mut rig = Rig::new();
    let mut writers = Vec::new();
    for len in [2, 3] {
        let (http, peer) = rig.http_send(Server, &RequestRecord::new());
        let mut writer = http;
        rig.run(HeadersFrame(response(200, &[])).encode_into(&mut writer))
            .unwrap();
        peer.take();
        let sink = rig.run(DataFrameHead { len }.encode_into(writer)).unwrap();
        writers.push((sink, peer));
    }
    let (three, peer_of_three) = writers.pop().unwrap();
    let (two, peer_of_two) = writers.pop().unwrap();
    // The writer of the one is put under the sink of the other.
    let mut other = None;
    let _ = two.map_io(|writer| other = Some(writer));
    let mut three = three.map_io(|_| other.take().expect("the writer was taken"));
    assert!(rig.run(three.write_all(&b"abc"[..], ())).is_err());
    assert_eq!(peer_of_two.take(), [0x00, 0x02]);
    assert_eq!(peer_of_three.take(), [0x00, 0x03]);
}

#[test]
fn an_end_given_back_is_reset_or_stopped_with_the_code_it_is_given() {
    let mut rig = Rig::new();
    let (http, peer) = rig.http_send(Server, &RequestRecord::new());
    let end = composed_send(http).into_only();
    end.reset(ErrorCode::H3_REQUEST_REJECTED);
    assert_eq!(peer.peer.reset_code(), Some(ErrorCode::H3_REQUEST_REJECTED));
    let (http, peer) = rig.http_receive(Server, &data_frame(b"a"), &RequestRecord::new());
    let end = composed_receive(http).into_only();
    let mut reader = end;
    reader.stop_in_place(ErrorCode::H3_EXCESSIVE_LOAD);
    assert_eq!(peer.stopped(), Some(ErrorCode::H3_EXCESSIVE_LOAD));
    assert!(matches!(
        rig.run(next(&mut reader)),
        Err(crate::ReadRequestStreamError::Failed)
    ));
}

/// The streams of a peer whose SETTINGS give the encoder a dynamic table of
/// 220 octets, which has the line of [`indexed`] and is acknowledged.
pub(super) fn with_table(rig: &mut Rig) -> [MemorySendStream; 2] {
    let control = rig.peer.open_unidirectional();
    control.write(&[0x00, 0x04, 0x03, 0x01, 0x40, 0xdc]);
    rig.settle();
    let (http, _peer) = rig.http_send(Client, &RequestRecord::new());
    let mut writer = http;
    rig.run(HeadersFrame(indexed()).encode_into(&mut writer))
        .unwrap();
    // The type of the decoder stream, and an Insert Count Increment of 1.
    let decoder = rig.peer.open_unidirectional();
    decoder.write(&[0x03, 0x01]);
    rig.settle();
    [control, decoder]
}

/// Headers whose `:authority` QPACK puts into the dynamic table.
fn indexed() -> crate::Headers {
    get(&[])
}

pub(super) fn outstanding(rig: &Rig) -> usize {
    rig.shared
        .borrow_mut()
        .direct(|op| op.outstanding_sections())
}

#[test]
fn a_head_dropped_before_its_first_octet_leaves_the_writer_and_qpack_as_they_were() {
    let mut rig = Rig::new();
    let _peer = with_table(&mut rig);
    rig.own.limit_next_write(0);
    let (http, peer) = rig.http_send(Client, &RequestRecord::new());
    let mut writer = composed_send(http).into_only();
    writer.0.0.request.set(&Method::GET);
    {
        let mut write = Box::pin(HeadersFrame(indexed()).encode_into(&mut writer));
        assert!(rig.waits(&mut write));
        assert_eq!(outstanding(&rig), 1);
    }
    assert_eq!(outstanding(&rig), 0);
    peer.peer.grant_write(1000);
    rig.run(HeadersFrame(indexed()).encode_into(&mut writer))
        .unwrap();
    assert_eq!(outstanding(&rig), 1);
    assert_eq!(peer.take()[0], 0x01);
    writer.finish().unwrap();
}

#[test]
fn a_head_dropped_after_its_first_octet_abandons_the_writer_and_keeps_the_section() {
    let mut rig = Rig::new();
    let _peer = with_table(&mut rig);
    rig.own.limit_next_write(1);
    let (http, peer) = rig.http_send(Client, &RequestRecord::new());
    let mut writer = http;
    {
        let mut write = Box::pin(HeadersFrame(indexed()).encode_into(&mut writer));
        assert!(rig.waits(&mut write));
    }
    assert_eq!(outstanding(&rig), 1);
    peer.peer.grant_write(1000);
    let error = rig
        .run(HeadersFrame(indexed()).encode_into(&mut writer))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );
    assert_eq!(peer.take(), [0x01]);
}

#[test]
fn a_whole_data_frame_or_a_head_dropped_before_its_first_octet_can_be_written_again() {
    let mut rig = Rig::new();
    // The room that the head takes.
    rig.own.limit_next_write(5);
    let (http, peer) = rig.http_send(Server, &RequestRecord::new());
    let mut writer = http;
    rig.run(HeadersFrame(response(200, &[])).encode_into(&mut writer))
        .unwrap();
    assert_eq!(peer.take().len(), 5);
    {
        let mut write = Box::pin(Data(data(b"abc")).encode_into(&mut writer));
        assert!(rig.waits(&mut write));
    }
    {
        let mut write = Box::pin(DataFrameHead { len: 3 }.encode_into(&mut writer));
        assert!(rig.waits(&mut write));
    }
    // Two octets of a head and one of a payload.
    peer.peer.grant_write(3);
    {
        let mut write = Box::pin(Data(data(b"abc")).encode_into(&mut writer));
        assert!(rig.waits(&mut write));
    }
    assert_eq!(peer.take(), [0x00, 0x03, b'a']);
    let error = rig
        .run(Data(data(b"abc")).encode_into(&mut writer))
        .unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::Interrupted),
        "{error:?}"
    );
}

#[test]
fn codecs_accept_an_owned_sending_component() {
    let mut rig = Rig::new();
    let (tx, peer) = rig.http_send(Server, &RequestRecord::new());
    rig.run(HeadersFrame(response(200, &[])).encode_into(tx))
        .unwrap();
    assert!(!peer.take().is_empty());
    for staged in [false, true] {
        let (mut tx, peer) = rig.http_send(Server, &RequestRecord::new());
        rig.run(HeadersFrame(response(200, &[])).encode_into(&mut tx))
            .unwrap();
        peer.take();
        if staged {
            let mut sink = rig.run(DataFrameHead { len: 3 }.encode_into(tx)).unwrap();
            rig.run(sink.write_all(Bytes::from_static(b"abc"), ()))
                .unwrap();
            let tx: Send<Server> = sink.finish().unwrap();
            tx.finish().unwrap();
        } else {
            rig.run(Data(*b"abc").encode_into(tx)).unwrap();
        }
        assert_eq!(peer.take(), data_frame(b"abc"));
    }
}

#[test]
fn a_split_frame_keeps_exclusive_use_until_its_last_byte() {
    let mut rig = Rig::new();
    let (mut writer, peer) = rig.http_send(Server, &RequestRecord::new());
    rig.run(HeadersFrame(response(200, &[])).encode_into(&mut writer))
        .unwrap();
    peer.take();
    let sink = rig
        .run(DataFrameHead { len: 2 }.encode_into(&mut writer))
        .unwrap();
    let sink = sink.map_io(|_| ());
    assert!(matches!(
        rig.run(Data(data(b"x")).encode_into(&mut writer)),
        Err(WriteRequestStreamError::WriteBusy)
    ));
    let mut sink = sink.map_io(|()| &mut writer);
    rig.run(sink.write_all(&b"ab"[..], ())).unwrap();
    let _completed = sink.map_io(|_| ());
    rig.run(Data(data(b"c")).encode_into(&mut writer)).unwrap();
    assert_eq!(peer.take(), [data_frame(b"ab"), data_frame(b"c")].concat());
}
