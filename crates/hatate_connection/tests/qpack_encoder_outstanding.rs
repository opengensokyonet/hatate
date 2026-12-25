//! What the encoder of a connection keeps of the field sections its peer has
//! not acknowledged: how many, and for how long the entries they refer to
//! stay in the dynamic table.
mod common;

use nitori_codec::EncodeInto as _;
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

use bytes::BytesMut;

use common::{
    Played, Seen, Writer, fields, marked, played,
    qpack::{accepted, read_step, static_get, step},
};
use hatate_connection::{
    Headers, HeadersFrame, PseudoHeaders, Server,
    quic::{BidirectionalStream, StopSending as _, StreamIdentity as _},
    test_support::{MemoryReceiveStream, MemorySendStream},
};
use hatate_wire::{Role, error_code::ErrorCode};
use iku_semantics::status::StatusCode;
use nitori_io::PollReadExt as _;

/// QPACK_DECODER_STREAM_ERROR ([RFC 9204 §6]).
const DECODER_STREAM_ERROR: ErrorCode = ErrorCode::new(sakuya_var_int::VarInt::from_u32(0x0202));

/// A server whose peer offers a dynamic table and plays its decoder.
struct Encoding {
    p: Played,
    encoder: MemoryReceiveStream,
    decoder: MemorySendStream,
    /// Kept: these streams last as long as the connection.
    _kept: (MemorySendStream, [MemoryReceiveStream; 2]),
}

/// The connection of a server whose peer's control stream is `control`.
fn encoding(control: &[u8]) -> Encoding {
    encoding_after(control, |_| {})
}

/// An [`encoding`] whose peer does `before` once its settings are there.
fn encoding_after(control: &[u8], before: impl FnOnce(&mut Played)) -> Encoding {
    let mut p = played(Role::Server);
    let control = p.peer_stream(control);
    let decoder = p.peer_stream(&[0x03]);
    before(&mut p);
    p.settle();
    let own_control = p.peer.accept_unidirectional().unwrap();
    let encoder = p.peer.accept_unidirectional().unwrap();
    let own_decoder = p.peer.accept_unidirectional().unwrap();
    encoder.read_available();
    Encoding {
        p,
        encoder,
        decoder,
        _kept: (control, [own_control, own_decoder]),
    }
}

impl Encoding {
    /// A request of the peer, read to its end: the stream the response comes
    /// on and the writer of it.
    fn request(&mut self) -> (MemoryReceiveStream, Writer<Server>) {
        let request = self.request_granting(None);
        (request.receive, request.writer)
    }

    /// A [`request`](Self::request) whose response stream takes `limit`
    /// octets and then no more, if a limit is given.
    fn request_granting(&mut self, limit: Option<usize>) -> Request {
        let BidirectionalStream { receive, send } = self.p.peer.open_bidirectional();
        if let Some(limit) = limit {
            receive.limit_new_response(limit);
        }
        let id = send.stream_id().get().get();
        send.write(&static_get());
        send.end();
        let (mut reader, writer) = accepted(&mut self.p).expect("accepted");
        for _ in 0..2 {
            assert!(matches!(
                read_step(&mut self.p, &mut reader),
                Poll::Ready(Ok(Seen::Headers(_) | Seen::End))
            ));
        }
        Request {
            receive,
            writer,
            id,
        }
    }

    /// Answers a request with the field `server: value`.
    fn answer(&mut self, value: &'static str) {
        let (receive, mut writer) = self.request();
        self.head(&mut writer, 200, &[("server", value)]);
        writer.finish().unwrap();
        self.p.settle();
        receive.read_available();
    }

    /// Whether answering with `value`, which the table does not have, inserts
    /// it: in a full table that evicts the oldest entry.
    fn inserts(&mut self, value: &'static str) -> bool {
        self.encoder.read_available();
        self.answer(value);
        !self.encoder.read_available().is_empty()
    }

    /// The peer cancels the stream `id` ([RFC 9204 §4.4.2]).
    fn cancel(&mut self, id: u64) {
        assert!(id < 63, "the identifier takes one octet");
        self.decoder.write(&[0x40 | u8::try_from(id).unwrap()]);
        assert!(!self.p.settle(), "{:?}", self.p.end);
    }

    /// Writes a response head with `status` and the fields `list`.
    fn head(
        &mut self,
        writer: &mut Writer<Server>,
        status: u16,
        list: &[(&'static str, &'static str)],
    ) {
        let head = response(status, list);
        let mut write = Box::pin(HeadersFrame(&head).encode_into(writer));
        assert!(matches!(step(&mut self.p, &mut write), Poll::Ready(Ok(()))));
    }
}

/// A request the server was given.
struct Request {
    receive: MemoryReceiveStream,
    writer: Writer<Server>,
    id: u64,
}

/// SETTINGS_QPACK_MAX_TABLE_CAPACITY = 164: four entries `server: aaN` of 41
/// octets, each the most the default policy inserts.
const CAPACITY_164: [u8; 6] = [0x00, 0x04, 0x03, 0x01, 0x40, 0xa4];

/// A connection whose table is full of the entries `server: aa0` to
/// `server: aa3`, all of them known received and none referred to.
fn full_table() -> Encoding {
    let mut server = encoding(&CAPACITY_164);
    for value in ["aa0", "aa1", "aa2", "aa3"] {
        server.answer(value);
        server.decoder.write(&[0x01]);
        assert!(!server.p.settle(), "{:?}", server.p.end);
    }
    server
}

/// A response head that refers to the oldest entry of [`full_table`] and is
/// longer than what a test lets the stream take.
fn referring_head() -> Headers {
    const LONG: &str = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
    response(200, &[("server", "aa0"), ("x-long", LONG)])
}

fn response(status: u16, list: &[(&'static str, &'static str)]) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(marked(StatusCode::new(status).unwrap())),
        fields: fields(list),
    }
}

/// The encoded Required Insert Count of the section in `frame`, a HEADERS
/// frame whose payload is shorter than 64 octets.
fn required_insert_count(frame: &[u8]) -> u8 {
    assert_eq!(frame[0], 0x01, "{frame:02x?}");
    assert_eq!(usize::from(frame[1]), frame.len() - 2, "{frame:02x?}");
    frame[2]
}

/// A connection whose encoder stream takes its type and the capacity of the
/// table, and no instruction after those until the peer grants more.
fn held_up() -> Encoding {
    // SETTINGS_QPACK_MAX_TABLE_CAPACITY = 4096: the capacity takes three octets.
    encoding_after(&[0x00, 0x04, 0x03, 0x01, 0x50, 0x00], |p| {
        // The control stream opens first, and is not held up.
        p.observer.limit_unidirectional_streams(1);
        p.settle();
        p.observer.limit_next_write(4);
        p.observer.limit_unidirectional_streams(16);
    })
}

#[test]
fn an_increment_for_an_insertion_not_yet_written_fails_the_connection() {
    let mut server = held_up();
    server.answer("aa0");
    assert!(server.encoder.read_available().is_empty());
    server.decoder.write(&[0x01]);
    assert!(server.p.settle(), "the peer cannot have received it");
    assert_eq!(server.p.closed_with(), Some(DECODER_STREAM_ERROR));
}

#[test]
fn an_increment_counts_each_insertion_once_it_is_written() {
    // Both insertions of one section, in the form they take here.
    let list = [("server", "aa0"), ("server", "aa1")];
    let mut server = encoding(&[0x00, 0x04, 0x03, 0x01, 0x50, 0x00]);
    let (_receive, mut writer) = server.request();
    server.head(&mut writer, 200, &list);
    server.p.settle();
    let both = server.encoder.read_available().len();
    assert_eq!(both % 2, 0, "two instructions of one length");

    // The stream takes the first, and all of the second but an octet.
    let mut server = held_up();
    let (_receive, mut writer) = server.request();
    server.head(&mut writer, 200, &list);
    server.encoder.grant_write(both - 1);
    assert!(!server.p.settle());
    assert_eq!(server.encoder.read_available().len(), both - 1);
    server.decoder.write(&[0x01]);
    assert!(
        !server.p.settle(),
        "the first is written: {:?}",
        server.p.end
    );

    server.decoder.write(&[0x01]);
    assert!(server.p.settle(), "the second is not written whole");
    assert_eq!(server.p.closed_with(), Some(DECODER_STREAM_ERROR));
}

#[test]
fn an_insertion_held_up_is_acknowledged_once_it_is_written() {
    let mut server = held_up();
    server.answer("aa0");
    server.encoder.grant_write(64);
    assert!(!server.p.settle());
    assert!(!server.encoder.read_available().is_empty());
    server.decoder.write(&[0x01]);
    assert!(!server.p.settle(), "{:?}", server.p.end);
    let (receive, mut writer) = server.request();
    server.head(&mut writer, 200, &[("server", "aa0")]);
    assert_ne!(required_insert_count(&receive.read_available()), 0);
}

#[test]
fn a_peer_that_never_acknowledges_stops_the_references_at_the_limit() {
    // SETTINGS_QPACK_MAX_TABLE_CAPACITY = 4096.
    let mut server = encoding(&[0x00, 0x04, 0x03, 0x01, 0x50, 0x00]);
    // One stream takes any number of informational responses, each of them a
    // field section of its own.
    let (receive, mut writer) = server.request();
    server.head(&mut writer, 103, &[("server", "x")]);
    assert_eq!(required_insert_count(&receive.read_available()), 0);
    // The peer has the insertion, and acknowledges no section after that.
    server.decoder.write(&[0x01]);
    assert!(!server.p.settle(), "{:?}", server.p.end);

    for n in 0..1024 {
        server.head(&mut writer, 103, &[("server", "x")]);
        assert_ne!(required_insert_count(&receive.read_available()), 0, "{n}");
    }
    for n in 0..8 {
        server.head(&mut writer, 103, &[("server", "x")]);
        assert_eq!(required_insert_count(&receive.read_available()), 0, "{n}");
    }
    // The bound is of the connection, not of the stream.
    let (receive, mut writer) = server.request();
    server.head(&mut writer, 200, &[("server", "x")]);
    assert_eq!(required_insert_count(&receive.read_available()), 0);
    assert!(server.p.end.is_none());
}

#[test]
fn a_head_dropped_after_octets_were_taken_keeps_its_references() {
    let mut server = full_table();
    let Request {
        receive,
        mut writer,
        id,
    } = server.request_granting(Some(12));
    let head = referring_head();
    let mut write = Box::pin(HeadersFrame(&head).encode_into(&mut writer));
    assert!(step(&mut server.p, &mut write).is_pending());
    drop(write);
    // The octet of the reference is among those the stream took.
    assert_eq!(receive.read_available().len(), 12);
    assert!(!server.inserts("bb4"), "the oldest entry was evicted");
    // Resetting the stream does not say that the peer reads none of it.
    drop(writer);
    assert!(receive.reset_code().is_some());
    assert!(!server.inserts("bb5"), "the oldest entry was evicted");

    server.cancel(id);
    assert!(server.inserts("bb6"));
}

#[test]
fn a_head_dropped_before_any_octet_was_taken_releases_its_references() {
    let mut server = full_table();
    let Request {
        receive,
        mut writer,
        ..
    } = server.request_granting(Some(0));
    let head = referring_head();
    let mut write = Box::pin(HeadersFrame(&head).encode_into(&mut writer));
    assert!(step(&mut server.p, &mut write).is_pending());
    drop(write);
    assert!(receive.read_available().is_empty());
    assert!(server.inserts("bb4"));
}

#[test]
fn a_head_whose_write_fails_releases_its_references() {
    let mut server = full_table();
    let Request {
        mut receive,
        mut writer,
        ..
    } = server.request_granting(Some(12));
    let head = referring_head();
    let mut write = Box::pin(HeadersFrame(&head).encode_into(&mut writer));
    assert!(step(&mut server.p, &mut write).is_pending());
    receive.stop_sending(ErrorCode::H3_REQUEST_CANCELLED);
    assert!(matches!(
        step(&mut server.p, &mut write),
        Poll::Ready(Err(_))
    ));
    drop(write);
    assert!(server.inserts("bb4"));
}

/// Where the Stream Cancellation of a request comes, relative to the encoding
/// of its response head.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Cancellation {
    /// After the head.
    After,
    /// Before the head, with STOP_SENDING, which fails the write.
    BeforeWithStop,
    /// Before the head, and once more after it.
    BeforeThenAgain,
    /// Before the head, and never again.
    Before,
}

/// Answers a request cancelled as `cancellation` says with a head that refers
/// to the oldest entry if it may, and then says how many of six new values are
/// inserted.
fn inserted_after(cancellation: Cancellation) -> usize {
    let mut server = full_table();
    let Request {
        mut receive,
        mut writer,
        id,
    } = server.request_granting(None);
    if cancellation != Cancellation::After {
        server.cancel(id);
    }
    if cancellation == Cancellation::BeforeWithStop {
        receive.stop_sending(ErrorCode::H3_REQUEST_CANCELLED);
    }
    let head = response(200, &[("server", "aa0")]);
    let mut write = Box::pin(HeadersFrame(&head).encode_into(&mut writer));
    let Poll::Ready(written) = step(&mut server.p, &mut write) else {
        panic!("the write is not held up");
    };
    drop(write);
    assert_eq!(
        written.is_ok(),
        cancellation != Cancellation::BeforeWithStop
    );
    receive.stop_sending(ErrorCode::H3_REQUEST_CANCELLED);
    drop(writer);
    if matches!(
        cancellation,
        Cancellation::After | Cancellation::BeforeThenAgain
    ) {
        server.cancel(id);
    }
    ["bb4", "bb5", "bb6", "bb7", "bb8", "bb9"]
        .into_iter()
        .filter(|value| {
            let inserted = server.inserts(value);
            if inserted {
                // Entries not yet known received would not be evicted either.
                server.decoder.write(&[0x01]);
                assert!(!server.p.settle(), "{:?}", server.p.end);
            }
            inserted
        })
        .count()
}

#[test]
fn no_order_of_cancellation_and_head_leaves_an_entry_held() {
    for cancellation in [
        Cancellation::After,
        Cancellation::BeforeWithStop,
        Cancellation::BeforeThenAgain,
        Cancellation::Before,
    ] {
        assert_eq!(inserted_after(cancellation), 6, "{cancellation:?}");
    }
}

/// A waker that unwinds.
struct Unwinding;

impl Wake for Unwinding {
    fn wake(self: Arc<Self>) {
        panic!("the reader's waker unwinds");
    }
}

#[test]
fn a_head_whose_write_unwinds_after_octets_were_taken_keeps_its_references() {
    let mut server = full_table();
    let Request {
        mut receive,
        mut writer,
        id,
    } = server.request_granting(Some(12));
    // The stream wakes the peer's reader once it has taken octets.
    let waker = Waker::from(Arc::new(Unwinding));
    let mut out = BytesMut::with_capacity(64);
    assert!(
        Pin::new(&mut receive)
            .poll_read(&mut Context::from_waker(&waker), &mut out)
            .is_pending()
    );
    let head = referring_head();
    let mut write = Box::pin(HeadersFrame(&head).encode_into(&mut writer));
    let unwound = catch_unwind(AssertUnwindSafe(|| {
        write
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    }));
    assert!(unwound.is_err());
    drop(write);
    assert!(!receive.read_available().is_empty());
    assert!(!server.inserts("bb4"), "the oldest entry was evicted");

    server.cancel(id);
    assert!(server.inserts("bb5"));
}
