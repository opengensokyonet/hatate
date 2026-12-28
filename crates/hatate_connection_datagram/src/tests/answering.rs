//! Who answers for a request without datagram semantics: the connection, until
//! the application or a protocol does.
use hatate_connection::{
    Data, DataFrameHead, error::StreamWriteError, frame::IntoHeaders,
    test_support::MemoryWriteError,
};
use iku_semantics::field::{FieldLine, FieldName, FieldValue};
use nitori_call::DirectAccess;

use super::*;

/// What the application did before the head was settled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Before {
    Nothing,
    StreamQueue,
}

const BEFORE: [Before; 2] = [Before::Nothing, Before::StreamQueue];

impl Before {
    fn apply(self, receive: &DatagramReceive<Counted>) {
        match self {
            Self::Nothing => {}
            Self::StreamQueue => receive.move_to_stream_queue().unwrap(),
        }
    }
}

/// Who answers for a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Answers {
    /// The connection, which may still find that it has no datagram semantics.
    Connection,
    /// The application or a protocol, and datagrams were not used.
    Application,
    /// Nobody has to: datagrams were used.
    Opened,
    /// The connection, by aborting the request.
    Forbidden,
}

/// Asks by what only an unused or a forbidden request allows. A request that the
/// connection answers for is forbidden after this.
fn answers(component: &impl HttpDatagramControl) -> Answers {
    if component.move_to_stream_queue().is_err() {
        return Answers::Forbidden;
    }
    match component.forbid_datagrams() {
        Ok(()) => Answers::Connection,
        Err(DatagramControlError::AlreadyAppManaged) => Answers::Application,
        Err(DatagramControlError::AlreadyOpen) => Answers::Opened,
        Err(other) => panic!("the connection lives: {other}"),
    }
}

/// Checks that a datagram aborts the request in both directions.
fn aborts(pair: &Pair, client: &mut Ends<Client>, server: &mut Ends<Server>) {
    pair.datagram_to_server(0, b"unwanted");
    aborted(pair, client, server);
}

fn aborted(pair: &Pair, client: &mut Ends<Client>, server: &mut Ends<Server>) {
    // The peer finds it before anything touches the ends of the server.
    pair.settle();
    assert_eq!(stopped_with(pair, client), H3_DATAGRAM_ERROR);
    loop {
        match pair.complete(client.reader.next_frame::<Headers>()) {
            Ok(Some(RequestStreamFrame::Headers(_))) => {}
            Err(ReadRequestStreamError::Stream {
                source:
                    StreamReadError {
                        source: MemoryReadError::Reset { code },
                    },
            }) => {
                assert_eq!(code, H3_DATAGRAM_ERROR);
                break;
            }
            _ => panic!("the server resets the stream"),
        }
    }
    assert_eq!(
        pair.write(server, response(200)),
        Err(WriteFailure::DatagramWithoutSemantics)
    );
    let read = pair.complete(server.reader.next_frame::<Headers>());
    assert!(matches!(
        read,
        Err(ReadRequestStreamError::RequestAborted {
            source: hatate_connection::RequestAbortedError {
                reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
            }
        })
    ));
}

/// The code with which the peer of `client` stopped the request.
fn stopped_with(pair: &Pair, client: &mut Ends<Client>) -> ErrorCode {
    let body = Data(DirectAccess(Bytes::from_static(b"x")));
    match pair.complete(body.encode_into(&mut client.writer)) {
        Err(WriteRequestStreamError::Stream {
            source:
                StreamWriteError {
                    source: MemoryWriteError::Stopped { code },
                },
        }) => code,
        other => panic!("the server stops the client: {other:?}"),
    }
}

#[test]
fn a_request_without_a_protocol_has_no_semantics_once_its_head_is_known() {
    for before in BEFORE {
        for head in [get, connect] {
            let pair = Pair::new();
            let mut client = pair.open();
            before.apply(&client.receive);
            pair.write(&mut client, head()).unwrap();
            assert_eq!(answers(&client.send), Answers::Forbidden, "{before:?}");

            let mut server = pair.accept();
            before.apply(&server.receive);
            pair.read_head(&mut server);
            assert_eq!(answers(&server.receive), Answers::Forbidden, "{before:?}");
            assert_eq!(answers(&server.send), Answers::Forbidden, "{before:?}");
            assert!(matches!(
                receive_once!(server.receive),
                Poll::Ready(Err(NoDatagramSemanticsError))
            ));
            aborts(&pair, &mut client, &mut server);
        }
    }
}

#[test]
fn a_datagram_that_came_before_the_head_aborts_as_the_head_is_read() {
    for before in BEFORE {
        let pair = Pair::new();
        let (mut client, mut server) = pair.request(get());
        before.apply(&server.receive);
        pair.datagram_to_server(0, b"early");
        // The head that shows it is still given out.
        pair.read_head(&mut server);
        aborted(&pair, &mut client, &mut server);
    }
}

#[test]
fn no_response_decides_about_an_extended_connect() {
    for before in BEFORE {
        for status in [103, 200, 403, 501] {
            let pair = Pair::new();
            let mut client = pair.open();
            before.apply(&client.receive);
            pair.write(&mut client, extended()).unwrap();
            let mut server = pair.accept();
            before.apply(&server.receive);
            pair.read_head(&mut server);
            pair.datagram_to_server(0, b"for the server");
            pair.datagram_to_client(0, b"for the client");

            // The response is written and read, though datagrams came.
            pair.write(&mut server, response(status)).unwrap();
            let case = (before, status);
            assert_eq!(pair.read_head(&mut client), Some(status), "{case:?}");
            for (receive, expected) in [
                (&mut server.receive, item(b"for the server")),
                (&mut client.receive, item(b"for the client")),
            ] {
                assert_eq!(payload(receive_once!(receive)), expected, "{case:?}");
                assert_eq!(answers(receive), Answers::Opened, "{case:?}");
            }
        }
    }
}

#[test]
fn after_a_refusal_the_application_can_still_say_that_a_request_has_no_semantics() {
    for status in [200, 403, 501] {
        let pair = Pair::new();
        let (mut client, mut server) = pair.request(extended());
        pair.read_head(&mut server);
        pair.write(&mut server, response(status)).unwrap();
        assert_eq!(pair.read_head(&mut client), Some(status));
        // This also says that it has none.
        assert_eq!(answers(&client.receive), Answers::Connection, "{status}");
        assert_eq!(answers(&server.receive), Answers::Connection, "{status}");
        aborts(&pair, &mut client, &mut server);
    }
}

#[test]
fn a_response_to_an_unknown_protocol_is_written_only_if_no_datagram_came() {
    let pair = Pair::new();
    let (mut client, mut server) = pair.request(extended());
    pair.read_head(&mut server);
    pair.datagram_to_server(0, b"early");
    server.send.forbid_datagrams().unwrap();
    assert_eq!(
        pair.write(&mut server, response(501)),
        Err(WriteFailure::DatagramWithoutSemantics)
    );
    aborted(&pair, &mut client, &mut server);

    let pair = Pair::new();
    let (mut client, mut server) = pair.request(extended());
    pair.read_head(&mut server);
    server.send.forbid_datagrams().unwrap();
    pair.write(&mut server, response(501)).unwrap();
    assert_eq!(pair.read_head(&mut client), Some(501));
    // The receiving side is still open.
    aborts(&pair, &mut client, &mut server);
}

#[test]
fn the_datagrams_of_a_refused_request_go_with_its_receiving_component() {
    for before in BEFORE {
        let pair = Pair::new();
        let (_client, mut server) = pair.request(extended());
        before.apply(&server.receive);
        pair.read_head(&mut server);
        pair.datagram_to_server(0, b"early");
        pair.write(&mut server, response(403)).unwrap();
        pair.datagram_to_server(0, b"late");
        assert_eq!(pair.waiting_at_server(), 2, "{before:?}");
        drop(server.receive);
        assert_eq!(pair.waiting_at_server(), 0, "{before:?}");
        // The next one is not kept either.
        pair.datagram_to_server(0, b"later");
        assert_eq!(pair.waiting_at_server(), 0, "{before:?}");
    }
}

#[test]
fn a_response_before_the_head_is_read_leaves_the_decision_to_the_head() {
    for before in BEFORE {
        for status in [200, 403] {
            let case = (before, status);
            let answered = |head| {
                let pair = Pair::new();
                let (client, mut server) = pair.request(head);
                before.apply(&server.receive);
                pair.datagram_to_server(0, b"early");
                // It is written, though a datagram came.
                pair.write(&mut server, response(status)).unwrap();
                assert_eq!(pair.waiting_at_server(), 1, "{case:?}");
                pair.read_head(&mut server);
                (pair, client, server)
            };

            let (pair, mut client, mut server) = answered(extended());
            assert_eq!(pair.waiting_at_server(), 1, "{case:?}");
            assert_eq!(
                payload(receive_once!(server.receive)),
                item(b"early"),
                "{case:?}"
            );
            // The stream goes on.
            server.writer.finish().unwrap();
            assert_eq!(pair.read_head(&mut client), Some(status), "{case:?}");
            let end = pair.complete(client.reader.next_frame::<Headers>());
            assert!(matches!(end, Ok(None)), "{case:?}");

            let (pair, mut client, mut server) = answered(get());
            aborted(&pair, &mut client, &mut server);
        }
    }
}

#[test]
fn an_application_that_answers_keeps_the_datagrams_of_any_request() {
    for before in BEFORE {
        let pair = Pair::new();
        let (_client, mut server) = pair.request(get());
        before.apply(&server.receive);
        server.send.disable_fallback().unwrap();
        pair.datagram_to_server(0, b"early");
        pair.read_head(&mut server);
        pair.write(&mut server, response(404)).unwrap();
        assert_eq!(answers(&server.receive), Answers::Application, "{before:?}");
        assert_eq!(payload(receive_once!(server.receive)), item(b"early"));
    }
}

#[test]
fn an_application_that_forbids_datagrams_has_the_next_one_abort_the_request() {
    let pair = Pair::new();
    let (mut client, mut server) = pair.request(extended());
    pair.read_head(&mut server);
    server.receive.forbid_datagrams().unwrap();
    server.send.forbid_datagrams().unwrap();
    for refused in [
        server.receive.disable_fallback(),
        server.send.close_datagrams(),
        server.receive.move_to_stream_queue(),
    ] {
        assert_eq!(
            refused,
            Err(DatagramControlError::WithoutSemantics {
                source: NoDatagramSemanticsError
            })
        );
    }
    assert_eq!(server.receive.drain(), Err(NoDatagramSemanticsError));
    assert_eq!(
        server.receive.stop_receiving(),
        Err(NoDatagramSemanticsError)
    );
    aborts(&pair, &mut client, &mut server);
}

#[test]
fn a_datagram_that_waits_aborts_the_request_as_it_is_forbidden() {
    let pair = Pair::new();
    let (mut client, mut server) = pair.request(extended());
    pair.datagram_to_server(0, b"early");
    server.send.forbid_datagrams().unwrap();
    aborted(&pair, &mut client, &mut server);
}

#[test]
fn a_receiving_stream_taken_before_its_head_is_read_leaves_the_datagrams_to_the_application() {
    let pair = Pair::new();
    let (_client, mut server) = pair.request(get());
    pair.datagram_to_server(0, b"early");
    assert!(server.reader.into_stream().is_ok());
    assert_eq!(answers(&server.send), Answers::Application);
    assert_eq!(payload(receive_once!(server.receive)), item(b"early"));
}

#[test]
fn a_complete_receiving_end_that_gives_its_stream_leaves_the_datagrams_to_the_application() {
    let pair = Pair::new();
    let mut client = pair.open();
    pair.write(&mut client, get()).unwrap();
    let BidirectionalStream { receive, send } = pair.accept_stream();
    pair.datagram_to_server(0, b"early");
    assert!(
        receive
            .take::<hatate_connection::Http>()
            .value
            .into_stream()
            .is_ok()
    );
    assert_eq!(answers(send.part::<crate::Part>()), Answers::Application);
}

#[test]
fn a_receiving_stream_taken_after_its_head_was_read_changes_nothing() {
    for (head, expected) in [
        (get(), Answers::Forbidden),
        (extended(), Answers::Connection),
    ] {
        let pair = Pair::new();
        let (_client, mut server) = pair.request(head);
        pair.read_head(&mut server);
        assert!(server.reader.into_stream().is_ok());
        assert_eq!(answers(&server.receive), expected);
    }
}

#[test]
fn a_sending_stream_taken_before_a_head_leaves_the_datagrams_to_the_application() {
    let pair = Pair::new();
    let client = pair.open();
    drop(client.writer.into_stream());
    assert_eq!(answers(&client.receive), Answers::Application);
    // A server writes no head of a request.
    let (_client, server) = pair.request(extended());
    drop(server.writer.into_stream());
    assert_eq!(answers(&server.receive), Answers::Connection);
}

#[test]
fn a_head_of_which_nothing_was_written_does_not_count_once_the_stream_is_taken() {
    let pair = Pair::new();
    pair.client.layer.limit_next_write(0);
    let mut client = pair.open();
    {
        let mut write = pin!(HeadersFrame(get()).encode_into(&mut client.writer));
        assert!(poll(write.as_mut()).is_pending());
    }
    assert_eq!(
        client.receive.move_to_stream_queue(),
        Err(NoDatagramSemanticsError.into())
    );
    drop(client.writer.into_stream());
    assert_eq!(answers(&client.receive), Answers::Application);
}

#[test]
fn a_head_of_which_nothing_was_written_does_not_count_after_a_reset() {
    for ended in [false, true] {
        let pair = Pair::new();
        pair.client.layer.limit_next_write(0);
        let mut client = pair.open();
        {
            let mut write = pin!(HeadersFrame(get()).encode_into(&mut client.writer));
            assert!(poll(write.as_mut()).is_pending());
        }
        if ended {
            pair.client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
            pair.settle();
            assert!(pair.client.driver.borrow().is_none());
        }
        client.writer.reset(ErrorCode::H3_REQUEST_CANCELLED);
        assert_eq!(
            client.receive.move_to_stream_queue(),
            Err(NoDatagramSemanticsError.into())
        );
    }
}

#[test]
fn a_head_of_which_nothing_was_written_does_not_count_after_the_connection_ended() {
    let pair = Pair::new();
    pair.client.layer.limit_next_write(0);
    let mut client = pair.open();
    {
        let mut write = pin!(HeadersFrame(get()).encode_into(&mut client.writer));
        assert!(poll(write.as_mut()).is_pending());
    }
    pair.client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    pair.settle();
    drop(client.writer.into_stream());
    client.receive.move_to_stream_queue().unwrap();
}

/// Headers that come from a function, which may do something first.
struct Late<F>(F);

impl<F: FnOnce() -> Headers> IntoHeaders for Late<F> {
    type Request = hatate_connection_extended_connect::RequestPseudoHeaders;
    type Fields = FieldSection;

    fn into_headers(self) -> Headers {
        self.0()
    }
}

/// Refuse trailers without consuming them until the method is known. Then an
/// abort takes precedence over tunnel and field errors.
#[test]
fn an_abort_is_told_before_what_is_wrong_with_trailers() {
    for early in [true, false] {
        for (tunnel, head) in [(true, connect()), (false, get())] {
            let pair = Pair::new();
            let (_client, mut server) = pair.request(head);
            if early {
                pair.datagram_to_server(0, b"early");
            }
            pair.write(&mut server, response(200)).unwrap();

            let Ends { reader, writer, .. } = &mut server;
            let premature = Late(|| panic!("trailers were consumed before the request"));
            assert!(matches!(
                pair.complete(HeadersFrame(premature).encode_into(&mut *writer)),
                Err(WriteRequestStreamError::RequestMethodUnknown)
            ));
            let read = pair.complete(reader.next_frame::<Headers>());
            assert!(matches!(read, Ok(Some(RequestStreamFrame::Headers(_)))));
            let trailers = Late(|| {
                let connection = FieldLine::with_default_indexing(
                    FieldName::from_static("connection").unwrap(),
                    FieldValue::from_static("close").unwrap(),
                );
                Headers {
                    pseudo: PseudoHeaders::Trailers,
                    fields: [connection].into_iter().collect(),
                }
            });
            let written = pair.complete(HeadersFrame(trailers).encode_into(writer));
            let told = match &written {
                Err(WriteRequestStreamError::RequestAborted {
                    source:
                        hatate_connection::RequestAbortedError {
                            reason:
                                hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics,
                        },
                }) => early,
                Err(WriteRequestStreamError::HeadersInTunnel) => !early && tunnel,
                Err(WriteRequestStreamError::ConnectionSpecificField { .. }) => !early && !tunnel,
                _ => false,
            };
            assert!(told, "early: {early}, tunnel: {tunnel}: {written:?}");
        }
    }
}

/// A datagram comes while the head is taken that the settings of the server do
/// not allow.
#[test]
fn an_abort_is_told_before_what_the_settings_do_not_allow() {
    for comes in [true, false] {
        let pair = Pair::without_extended_connect();
        let mut client = pair.open();
        client.receive.forbid_datagrams().unwrap();
        let head = Late(|| {
            if comes {
                pair.datagram_to_client(0, b"unwanted");
            }
            extended()
        });
        let written = pair.complete(HeadersFrame(head).encode_into(&mut client.writer));
        let told = match &written {
            Err(WriteRequestStreamError::RequestAborted {
                source:
                    hatate_connection::RequestAbortedError {
                        reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics,
                    },
            }) => comes,
            Err(WriteRequestStreamError::ExtendedConnectNotEnabled) => !comes,
            _ => false,
        };
        assert!(told, "{comes}: {written:?}");
    }
}

/// A datagram aborts the request, and then the server turns it away, between
/// two borrows of the connection by the write of the head.
#[test]
fn an_abort_is_told_before_a_goaway_frame_that_comes_after_it() {
    for borrow in 0.. {
        let pair = Rc::new(Pair::new());
        let mut client = pair.open();
        client.receive.forbid_datagrams().unwrap();
        let both = Rc::clone(&pair);
        let happens = Box::new(move || {
            both.datagram_to_client(0, b"unwanted");
            let first = hatate_wire::frame::GoawayId::new(VarInt::from_u32(0));
            both.server.handle.send_goaway(first).unwrap();
            both.settle();
            assert!(both.client.handle.peer_goaway().is_some());
        });
        let meanwhile = &pair.client.shared.meanwhile;
        *meanwhile.borrow_mut() = Some((borrow, happens));
        let written = poll(pin!(HeadersFrame(get()).encode_into(&mut client.writer)));
        if meanwhile.take().is_some() {
            assert!(borrow > 1, "the write borrows the connection");
            break;
        }
        assert!(
            matches!(
                written,
                Poll::Ready(
                    Ok(()) | Err(WriteRequestStreamError::RequestAborted {
                        source: hatate_connection::RequestAbortedError {
                            reason:
                                hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                        }
                    })
                )
            ),
            "{borrow}: {written:?}"
        );
    }
}

/// The same for a DATA frame that may not come, or that is too long.
#[test]
fn an_abort_is_told_before_what_is_wrong_with_a_data_frame() {
    for (head_first, len) in [(false, 1), (true, u64::MAX)] {
        for comes in [true, false] {
            let pair = Rc::new(Pair::new());
            let mut client = pair.open();
            client.receive.forbid_datagrams().unwrap();
            if head_first {
                pair.write(&mut client, get()).unwrap();
            }
            if comes {
                let both = Rc::clone(&pair);
                let happens = Box::new(move || both.datagram_to_client(0, b"unwanted"));
                *pair.client.shared.meanwhile.borrow_mut() = Some((0, happens));
            }
            let written = poll(pin!(DataFrameHead { len }.encode_into(&mut client.writer)));
            assert!(pair.client.shared.meanwhile.take().is_none());
            let Poll::Ready(Err(error)) = written else {
                panic!("{head_first}, {comes}: the frame is refused");
            };
            let told = match &error {
                WriteRequestStreamError::RequestAborted {
                    source:
                        hatate_connection::RequestAbortedError {
                            reason:
                                hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics,
                        },
                } => comes,
                WriteRequestStreamError::DataBeforeHead => !comes && !head_first,
                WriteRequestStreamError::PayloadTooLong { .. } => !comes && head_first,
                _ => false,
            };
            assert!(told, "{head_first}, {comes}: {error:?}");
        }
    }
}
