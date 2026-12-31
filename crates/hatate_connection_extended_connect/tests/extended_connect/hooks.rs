//! What a protocol part is told of the head and the final response of a
//! request, and what becomes of an abort it leaves there.
use nitori_codec::EncodeInto as _;
use std::cell::Cell;

use hatate_connection::{
    ConnectionChoices,
    protocol::{
        ContentField, PartKeeps, PartStart, RequestAbort, RequestAbortHandle, SettledRequestHead,
        StreamSide, TrackRequestStreams, request_ends::AbortableRequestEnds,
        stream_ends::PartStreamEnds,
    },
    quic::{StopSending as _, StreamId},
    test_support::MemoryBidirectionalStream,
};
use hatate_wire::settings::set::SettingList;
use hatate_wire_datagram::H3_DATAGRAM_ERROR;
use iku_semantics::status::StatusCode;
use nitori_driver::{id::Numbered, nitori_hetero::list::List0};

use super::*;

#[path = "../../../hatate_connection/tests/empty_part/mod.rs"]
mod empty_part;

/// Notes what it is told, and aborts the request where a test asks for it.
#[derive(Numbered)]
pub struct Hooks;

empty_part::no_streams!(Hooks);

#[doc(hidden)]
#[macro_export]
macro_rules! __hooks_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {} []] }
    };
}
pub use crate::__hooks_part_entry as Hooks;

impl<C: ConnectionChoices, P> hatate_connection::protocol::Part<C, P> for Hooks {
    type Output = P;
}

impl<T: ConnectionComposition> PartKeeps<T> for Hooks {}
impl<T: ConnectionComposition> PartStreamEnds<T> for Hooks {}

impl PartStart for Hooks {
    type Wire = empty_part::Wire;
    type Local = ();
    type RequestEnds = AbortableRequestEnds;

    fn local_slots((): (), _: Role) -> <List0 as SettingList>::Slots {
        <List0 as SettingList>::empty()
    }
}

struct Hooked;
hatate_connection::composition!(impl for Hooked: LayerChoices<MemoryLayer>, [Http, Part, Hooks]);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Seen {
    Delivered,
    Ordinary,
    Connect,
    Extended {
        protocol: Token,
        https: bool,
        authority: bool,
        content_field: Option<ContentField>,
    },
    FinalResponse {
        side: StreamSide,
        status: u16,
        content_field: Option<ContentField>,
    },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AbortAt {
    Head,
    FinalResponse,
}

thread_local! {
    static SEEN: RefCell<Vec<Seen>> = const { RefCell::new(Vec::new()) };
    static HANDLE: RefCell<Option<RequestAbortHandle>> = const { RefCell::new(None) };
    static ABORT_AT: Cell<Option<AbortAt>> = const { Cell::new(None) };
}

fn seen() -> Vec<Seen> {
    SEEN.take()
}

/// Aborts both sides of `stream` if the test asks for it here.
fn abort_at<T: ConnectionComposition>(
    here: AbortAt,
    driver: &mut hatate_connection::ConnectionOp<'_, T>,
    stream: StreamId,
) {
    if ABORT_AT.get() != Some(here) {
        return;
    }
    ABORT_AT.set(None);
    let handle = HANDLE.with_borrow(Clone::clone).expect("delivered before");
    for side in [StreamSide::Receive, StreamSide::Send] {
        handle.abort(side, RequestAbort::DatagramWithoutSemantics);
        driver.abort_request_end(stream, side, RequestAbort::DatagramWithoutSemantics);
    }
}

impl<T: ConnectionComposition> TrackRequestStreams<T> for Hooks {
    const TRACKS: bool = true;

    fn delivered(
        _: &mut hatate_connection::ConnectionOp<'_, T>,
        _: StreamId,
        abort: RequestAbortHandle,
    ) {
        SEEN.with_borrow_mut(|seen| seen.push(Seen::Delivered));
        HANDLE.set(Some(abort));
    }

    fn request_head_settled(
        driver: &mut hatate_connection::ConnectionOp<'_, T>,
        stream: StreamId,
        head: SettledRequestHead<'_>,
    ) {
        let head = match head {
            SettledRequestHead::Ordinary => Seen::Ordinary,
            SettledRequestHead::Connect => Seen::Connect,
            SettledRequestHead::ExtendedConnect {
                protocol,
                https,
                authority,
                content_field,
            } => Seen::Extended {
                protocol: protocol.clone(),
                https,
                authority,
                content_field,
            },
        };
        SEEN.with_borrow_mut(|seen| seen.push(head));
        abort_at(AbortAt::Head, driver, stream);
    }

    fn final_response(
        driver: &mut hatate_connection::ConnectionOp<'_, T>,
        stream: StreamId,
        side: StreamSide,
        status: StatusCode,
        content_field: Option<ContentField>,
    ) {
        SEEN.with_borrow_mut(|seen| {
            seen.push(Seen::FinalResponse {
                side,
                status: status.get(),
                content_field,
            });
        });
        abort_at(AbortAt::FinalResponse, driver, stream);
    }
}

type Driver = ConnectionDriver<Shared<Hooked>>;
type Handle = ConnectionHandle<Shared<Hooked>>;
type Stream<R> = BidirectionalStream<
    hatate_connection::ReceiveEnd<Shared<Hooked>, R>,
    hatate_connection::SendEnd<Shared<Hooked>, R>,
>;

fn server_reading(
    lines: &[(&[u8], &[u8])],
) -> (
    Driver,
    Handle,
    Stream<hatate_connection::Server>,
    MemoryBidirectionalStream,
) {
    let (peer, server) = memory_layers();
    let (mut driver, handle) = share(
        ConnectionCore::<Hooked>::with_settings(
            server,
            Role::Server,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![(), Settings::enabled(), ()]),
        )
        .unwrap(),
    );
    let raw = peer.open_bidirectional();
    raw.send.write(&wire_headers(lines));
    let stream = drive(&mut [&mut driver], handle.accept_request()).unwrap();
    assert_eq!(seen(), [Seen::Delivered]);
    (driver, handle, stream, raw)
}

/// A client with a request stream, whose peer has sent `settings`.
fn client_opening(
    settings: &[u8],
) -> (
    Driver,
    MemoryLayer,
    Stream<hatate_connection::Client>,
    MemoryBidirectionalStream,
) {
    let (client, peer) = memory_layers();
    let (mut driver, handle) = share(ConnectionCore::<Hooked>::new(client.clone(), Role::Client));
    peer.open_unidirectional().write(settings);
    let stream = drive(&mut [&mut driver], handle.open_request()).unwrap();
    let raw = peer.accept_bidirectional().unwrap();
    assert_eq!(seen(), [Seen::Delivered]);
    (driver, peer, stream, raw)
}

const GET: &[(&[u8], &[u8])] = &[
    (b":method", b"GET"),
    (b":scheme", b"https"),
    (b":path", b"/"),
    (b":authority", b"example.com"),
];

const ENABLED: &[u8] = &[0, 4, 2, 8, 1];

#[test]
fn a_server_tells_what_the_head_it_decoded_says() {
    let connect: &[(&[u8], &[u8])] = &[(b":method", b"CONNECT"), (b":authority", b"example.com:1")];
    let with_length = [WEBSOCKET, &[(b"content-length", b"0")]].concat();
    let other: &[(&[u8], &[u8])] = &[
        (b":method", b"CONNECT"),
        (b":protocol", b"other"),
        (b":scheme", b"http"),
        (b":path", b"/"),
        (b"host", b"example.com"),
        (b"content-type", b"text/plain"),
    ];
    let websocket = |content_field| Seen::Extended {
        protocol: Token::from_static("websocket").unwrap(),
        https: true,
        authority: true,
        content_field,
    };
    for (lines, head) in [
        (GET, Seen::Ordinary),
        (connect, Seen::Connect),
        (WEBSOCKET, websocket(None)),
        (&with_length, websocket(Some(ContentField::Length))),
        (
            other,
            Seen::Extended {
                protocol: Token::from_static("other").unwrap(),
                https: false,
                authority: false,
                content_field: Some(ContentField::Type),
            },
        ),
    ] {
        let (mut driver, _handle, mut stream, _raw) = server_reading(lines);
        let read = drive(
            &mut [&mut driver],
            stream
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        );
        assert!(matches!(read, Ok(Some(RequestStreamFrame::Headers(_)))));
        assert_eq!(seen(), [head]);
    }
}

#[test]
fn a_malformed_head_settles_nothing() {
    let (mut driver, _handle, mut stream, _raw) =
        server_reading(&[(b":method", b"GET"), (b":path", b"/")]);
    let read = drive(
        &mut [&mut driver],
        stream
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    assert!(read.is_err());
    assert_eq!(seen(), []);
}

/// The head was decoded before the abort: it is given, and the next read
/// reports the abort.
#[test]
fn an_abort_as_the_request_head_settles_leaves_the_head() {
    let (mut driver, _handle, mut stream, raw) = server_reading(GET);
    ABORT_AT.set(Some(AbortAt::Head));
    let read = drive(
        &mut [&mut driver],
        stream
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    assert!(matches!(read, Ok(Some(RequestStreamFrame::Headers(_)))));
    assert_eq!(raw.send.stopped(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(raw.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    let read = drive(
        &mut [&mut driver],
        stream
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    assert!(matches!(
        read,
        Err(ReadRequestStreamError::RequestAborted {
            source: hatate_connection::RequestAbortedError {
                reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
            }
        })
    ));
    let written = drive(
        &mut [&mut driver],
        HeadersFrame(status(200)).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
    );
    assert!(matches!(
        written,
        Err(WriteRequestStreamError::RequestAborted {
            source: hatate_connection::RequestAbortedError {
                reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
            }
        })
    ));
}

#[test]
fn a_head_that_is_not_encoded_settles_nothing() {
    // SETTINGS that did not arrive in full, and without the setting.
    for (settings, pending) in [(&[0, 4, 2, 8][..], true), (&[0, 4, 0], false)] {
        let (mut driver, _peer, mut stream, _raw) = client_opening(settings);
        let refused = drive(
            &mut [&mut driver],
            HeadersFrame(extended(b"example.com"))
                .encode_into(stream.send.part_mut::<hatate_connection::Http>()),
        );
        match refused {
            Err(WriteRequestStreamError::SettingsPending) => assert!(pending),
            Err(WriteRequestStreamError::ExtendedConnectNotEnabled) => assert!(!pending),
            other => panic!("unexpected: {other:?}"),
        }
        assert_eq!(seen(), []);
        drive(
            &mut [&mut driver],
            HeadersFrame(ordinary()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        assert_eq!(seen(), [Seen::Ordinary]);
    }
}

#[test]
fn a_head_written_after_one_that_failed_settles_again() {
    let (mut driver, _peer, mut stream, mut raw) = client_opening(ENABLED);
    raw.receive.stop_sending(ErrorCode::H3_NO_ERROR);
    for head in [extended(b"example.com"), ordinary()] {
        let written = drive(
            &mut [&mut driver],
            HeadersFrame(head).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
        );
        assert!(matches!(
            written,
            Err(WriteRequestStreamError::Stream { .. })
        ));
    }
    let websocket = Seen::Extended {
        protocol: Token::from_static("websocket").unwrap(),
        https: true,
        authority: true,
        content_field: None,
    };
    assert_eq!(seen(), [websocket, Seen::Ordinary]);
}

fn status(code: u16) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(allow(StatusCode::new(code).unwrap())),
        fields: FieldSection::new(),
    }
}

#[test]
fn only_the_final_response_is_told() {
    let (mut driver, _peer, mut stream, raw) = client_opening(ENABLED);
    drive(
        &mut [&mut driver],
        HeadersFrame(ordinary()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    assert_eq!(seen(), [Seen::Ordinary]);
    raw.send.write(&wire_headers(&[(b":status", b"103")]));
    raw.send.write(&wire_headers(&[
        (b":status", b"200"),
        (b"content-length", b"0"),
    ]));
    for told in [
        &[][..],
        &[Seen::FinalResponse {
            side: StreamSide::Receive,
            status: 200,
            content_field: Some(ContentField::Length),
        }],
    ] {
        let read = drive(
            &mut [&mut driver],
            stream
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        );
        assert!(matches!(read, Ok(Some(RequestStreamFrame::Headers(_)))));
        assert_eq!(seen(), told);
    }

    let (mut driver, _handle, mut stream, _raw) = server_reading(GET);
    drive(
        &mut [&mut driver],
        HeadersFrame(status(103)).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    assert_eq!(seen(), []);
    drive(
        &mut [&mut driver],
        HeadersFrame(status(204)).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    assert_eq!(
        seen(),
        [Seen::FinalResponse {
            side: StreamSide::Send,
            status: 204,
            content_field: None,
        }]
    );
}

#[test]
fn an_abort_at_the_final_response_fails_the_operation_that_handles_it() {
    let (mut driver, _peer, mut stream, raw) = client_opening(ENABLED);
    drive(
        &mut [&mut driver],
        HeadersFrame(ordinary()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    raw.send.write(&wire_headers(&[(b":status", b"200")]));
    ABORT_AT.set(Some(AbortAt::FinalResponse));
    let read = drive(
        &mut [&mut driver],
        stream
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    assert!(matches!(
        read,
        Err(ReadRequestStreamError::RequestAborted {
            source: hatate_connection::RequestAbortedError {
                reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
            }
        })
    ));
    assert_eq!(raw.send.stopped(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(raw.receive.reset_code(), Some(H3_DATAGRAM_ERROR));

    seen();
    let (mut driver, _handle, mut stream, raw) = server_reading(GET);
    ABORT_AT.set(Some(AbortAt::FinalResponse));
    let written = drive(
        &mut [&mut driver],
        HeadersFrame(status(200)).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
    );
    assert!(matches!(
        written,
        Err(WriteRequestStreamError::RequestAborted {
            source: hatate_connection::RequestAbortedError {
                reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
            }
        })
    ));
    assert!(raw.receive.read_available().is_empty());
    assert_eq!(raw.send.stopped(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(raw.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
}
