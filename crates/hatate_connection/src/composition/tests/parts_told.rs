//! What the record of a request says by the time the protocol parts are told of
//! its head and of its final response, on streams that are read and written.
use alloc::{rc::Rc, vec::Vec};
use core::{
    cell::RefCell,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use std::thread_local;

use hatate_wire::Role;
use iku_semantics::{field::FieldSection, method::Method, status::StatusCode};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_codec::EncodeInto as _;
use nitori_driver::id::Numbered;

use super::bare_part::{bare_part, bare_part_entry as Noting};
use crate::{
    ConnectionComposition, ConnectionCore, ConnectionDriver, ConnectionHandle, Headers,
    HeadersFrame, Http, LayerChoices, PseudoHeaders, RequestPseudoHeaders, RequestStreamFrame,
    protocol::{
        ContentField, RequestAbortHandle, SettledRequestHead, StreamSide, TrackRequestStreams,
        stream_ends::PartStreamEnds,
    },
    quic::StreamId,
    request_record::{MethodClass, RequestRecord},
    request_stream::tests::received::{get, marked, response},
    test_support::{MemoryLayer, memory_layers},
};

/// Notes what the record of the request says when it is told something.
#[derive(Numbered)]
struct Noting;

bare_part!(Noting);

impl<T: ConnectionComposition> PartStreamEnds<T> for Noting {}

#[expect(
    dead_code,
    reason = "the views of a driver have methods that nothing here calls"
)]
mod noted {
    use super::*;

    pub(super) struct Noted;
    crate::composition!(impl for Noted: LayerChoices<MemoryLayer>, [Http, Noting]);
}
use noted::Noted;

#[derive(Debug, PartialEq, Eq)]
struct Note {
    told: Told,
    method: Option<MethodClass>,
    final_response: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Told {
    Head,
    FinalResponse(StreamSide),
}

thread_local! {
    static RECORD: RefCell<Option<RequestRecord>> = const { RefCell::new(None) };
    static NOTES: RefCell<Vec<Note>> = const { RefCell::new(Vec::new()) };
}

fn record() -> RequestRecord {
    RECORD.with_borrow(Clone::clone).expect("a request came")
}

fn note(told: Told) {
    let record = record();
    let note = Note {
        told,
        method: record.method(),
        final_response: record.final_response_reached(),
    };
    NOTES.with_borrow_mut(|notes| notes.push(note));
}

impl<T: ConnectionComposition> TrackRequestStreams<T> for Noting {
    const TRACKS: bool = true;

    fn delivered(_: &mut crate::ConnectionOp<'_, T>, _: StreamId, abort: RequestAbortHandle) {
        RECORD.set(Some(abort.record()));
    }

    fn request_head_settled(
        _: &mut crate::ConnectionOp<'_, T>,
        _: StreamId,
        _: SettledRequestHead<'_>,
    ) {
        note(Told::Head);
    }

    fn final_response(
        _: &mut crate::ConnectionOp<'_, T>,
        _: StreamId,
        side: StreamSide,
        _: StatusCode,
        _: Option<ContentField>,
    ) {
        note(Told::FinalResponse(side));
    }
}

type Shared = Rc<RefCell<ConnectionCore<Noted>>>;

fn endpoint(
    layer: MemoryLayer,
    role: Role,
) -> (ConnectionDriver<Shared>, ConnectionHandle<Shared>) {
    let shared = Rc::new(RefCell::new(ConnectionCore::<Noted>::new(layer, role)));
    (
        ConnectionDriver::new(shared.clone()).unwrap(),
        ConnectionHandle::new(shared).unwrap(),
    )
}

fn run<F: Future>(driver: &mut ConnectionDriver<Shared>, operation: F) -> F::Output {
    let mut operation = pin!(operation);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..30 {
        if let Poll::Ready(output) = operation.as_mut().poll(&mut cx) {
            return output;
        }
        assert!(Pin::new(&mut *driver).poll(&mut cx).is_pending());
    }
    panic!("the operation is stuck");
}

const HEAD_SETTLED: Note = Note {
    told: Told::Head,
    method: Some(MethodClass::Other),
    final_response: false,
};

const fn responded(side: StreamSide) -> Note {
    Note {
        told: Told::FinalResponse(side),
        method: Some(MethodClass::Other),
        final_response: true,
    }
}

#[test]
fn a_reader_notes_the_final_response_before_the_parts_are_told() {
    let (client, peer) = memory_layers();
    let (mut driver, handle) = endpoint(client, Role::Client);
    let mut stream = run(&mut driver, handle.open_request()).unwrap();
    assert_eq!(record().method(), None);
    let head: Headers = Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method: marked(Method::GET),
            scheme: marked(Scheme::HTTPS),
            authority: Some(marked(Authority::new(&b"example.com"[..]).unwrap())),
            path: marked(PathAndQuery::ROOT),
        }),
        fields: FieldSection::new(),
    };
    run(
        &mut driver,
        HeadersFrame(head).encode_into(stream.send.part_mut::<crate::Http>()),
    )
    .unwrap();
    assert_eq!(NOTES.take(), [HEAD_SETTLED]);

    let raw = peer.accept_bidirectional().unwrap();
    for (status, reached) in [("103", false), ("200", true)] {
        raw.send.write(&response(status, &[]));
        let read = stream
            .receive
            .part_mut::<crate::Http>()
            .next_frame::<Headers>();
        assert!(matches!(
            run(&mut driver, read),
            Ok(Some(RequestStreamFrame::Headers(_)))
        ));
        assert_eq!(record().final_response_reached(), reached);
    }
    assert_eq!(NOTES.take(), [responded(StreamSide::Receive)]);
}

#[test]
fn a_writer_notes_the_final_response_before_the_parts_are_told() {
    let (peer, server) = memory_layers();
    let (mut driver, handle) = endpoint(server, Role::Server);
    let raw = peer.open_bidirectional();
    raw.send.write(&get());
    let mut stream = run(&mut driver, handle.accept_request()).unwrap();
    assert_eq!(record().method(), None);
    let read = stream
        .receive
        .part_mut::<crate::Http>()
        .next_frame::<Headers>();
    assert!(matches!(
        run(&mut driver, read),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    assert_eq!(NOTES.take(), [HEAD_SETTLED]);

    for (status, reached) in [(103, false), (200, true)] {
        let head: Headers = Headers {
            pseudo: PseudoHeaders::Response(marked(StatusCode::new(status).unwrap())),
            fields: FieldSection::new(),
        };
        run(
            &mut driver,
            HeadersFrame(head).encode_into(stream.send.part_mut::<crate::Http>()),
        )
        .unwrap();
        assert_eq!(record().final_response_reached(), reached);
    }
    assert_eq!(NOTES.take(), [responded(StreamSide::Send)]);
}
