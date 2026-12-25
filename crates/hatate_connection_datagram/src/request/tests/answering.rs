//! Who answers for a request without datagram semantics: the connection, until
//! the application or a protocol does.
use hatate_connection::protocol::TrackRequestStreams;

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
    pair.settle();
    assert_eq!(
        pair.write(server, response(200)),
        Err(WriteFailure::DatagramWithoutSemantics)
    );
    let read = pair.complete(server.reader.next_frame::<RequestStreamFrame<_>>());
    assert!(matches!(
        read,
        Err(ReadRequestStreamError::DatagramWithoutSemantics)
    ));
    loop {
        match pair.complete(client.reader.next_frame::<RequestStreamFrame<_>>()) {
            Ok(Some(RequestStreamFrame::Headers(_))) => {}
            Err(ReadRequestStreamError::Stream {
                source:
                    StreamReadError {
                        source: MemoryReadError::Reset { code },
                    },
            }) => {
                assert_eq!(code, H3_DATAGRAM_ERROR);
                return;
            }
            _ => panic!("the server resets the stream"),
        }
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
fn the_application_or_a_protocol_answers_for_the_protocols_that_use_datagrams() {
    for before in BEFORE {
        for protocol in ["listed", "owned"] {
            let pair = Pair::listing();
            let mut client = pair.open();
            before.apply(&client.receive);
            pair.write(&mut client, extended(protocol)).unwrap();
            assert_eq!(answers(&client.send), Answers::Application, "{protocol}");

            let mut server = pair.accept();
            before.apply(&server.receive);
            pair.datagram_to_server(0, b"early");
            pair.read_head(&mut server);
            assert_eq!(answers(&server.receive), Answers::Application, "{protocol}");
            // Not even a refusal aborts it.
            pair.write(&mut server, response(403)).unwrap();
            assert_eq!(answers(&server.receive), Answers::Application, "{protocol}");
            assert_eq!(payload(receive_once!(server.receive)), item(b"early"));
            assert_eq!(answers(&server.receive), Answers::Opened);
        }
    }
}

#[test]
fn a_protocol_is_listed_by_each_endpoint_for_itself() {
    let config = Config {
        datagram_protocols: vec![Protocol::from_static("listed").unwrap()],
        ..Config::default()
    };
    let pair = Pair::with(Config::default(), config);
    let (client, mut server) = pair.request(extended("listed"));
    pair.read_head(&mut server);
    assert_eq!(answers(&client.send), Answers::Connection);
    assert_eq!(answers(&server.send), Answers::Application);
}

#[test]
fn another_protocol_is_left_open_until_a_response_refuses_it() {
    let pair = Pair::listing();
    let (mut client, mut server) = pair.request(extended("unlisted"));
    pair.read_head(&mut server);
    pair.write(&mut server, response(103)).unwrap();
    pair.read_head(&mut client);
    client.receive.move_to_stream_queue().unwrap();
    pair.write(&mut server, response(501)).unwrap();
    assert_eq!(answers(&server.receive), Answers::Forbidden);
    // The client said something about its datagrams, and decides itself.
    pair.read_head(&mut client);
    assert_eq!(answers(&client.receive), Answers::Connection);
    // The response was written, and the abort does not overtake it.
    pair.datagram_to_server(0, b"unwanted");
    assert!(matches!(
        pair.complete(server.reader.next_frame::<RequestStreamFrame<_>>()),
        Err(ReadRequestStreamError::DatagramWithoutSemantics)
    ));
}

#[test]
fn a_client_whose_request_is_refused_has_no_semantics_either() {
    for (status, expected) in [(200, Answers::Connection), (404, Answers::Forbidden)] {
        let pair = Pair::new();
        let (mut client, mut server) = pair.request(extended("unlisted"));
        pair.read_head(&mut server);
        pair.write(&mut server, response(status)).unwrap();
        pair.read_head(&mut client);
        assert_eq!(answers(&client.receive), expected, "{status}");
        assert_eq!(answers(&server.receive), expected, "{status}");
    }
}

#[test]
fn a_refusal_after_an_early_datagram_is_not_written() {
    let pair = Pair::new();
    let (mut client, mut server) = pair.request(extended("unlisted"));
    pair.read_head(&mut server);
    pair.datagram_to_server(0, b"early");
    assert_eq!(
        pair.write(&mut server, response(403)),
        Err(WriteFailure::DatagramWithoutSemantics)
    );
    aborted(&pair, &mut client, &mut server);
}

#[test]
fn a_success_after_an_early_datagram_is_written_and_the_datagram_stays() {
    let pair = Pair::new();
    let (_client, mut server) = pair.request(extended("unlisted"));
    pair.read_head(&mut server);
    pair.datagram_to_server(0, b"early");
    pair.write(&mut server, response(200)).unwrap();
    assert_eq!(payload(receive_once!(server.receive)), item(b"early"));
}

#[test]
fn a_request_with_a_queue_of_its_own_is_not_forbidden_by_a_refusal() {
    let pair = Pair::new();
    let (_client, mut server) = pair.request(extended("unlisted"));
    pair.read_head(&mut server);
    server.send.move_to_stream_queue().unwrap();
    pair.datagram_to_server(0, b"early");
    pair.write(&mut server, response(403)).unwrap();
    assert_eq!(answers(&server.send), Answers::Connection);
}

#[test]
fn a_refusal_before_the_head_is_read_waits_for_the_head() {
    for (protocol, before, expected) in [
        ("unlisted", Before::Nothing, Answers::Forbidden),
        ("unlisted", Before::StreamQueue, Answers::Connection),
        ("listed", Before::Nothing, Answers::Application),
        ("owned", Before::Nothing, Answers::Application),
    ] {
        let pair = Pair::listing();
        let (_client, mut server) = pair.request(extended(protocol));
        before.apply(&server.receive);
        pair.datagram_to_server(0, b"early");
        // It is written, though a datagram came.
        pair.write(&mut server, response(403)).unwrap();
        pair.read_head(&mut server);
        assert_eq!(answers(&server.receive), expected, "{protocol} {before:?}");
    }
}

#[test]
fn a_success_before_the_head_is_read_forbids_nothing() {
    let pair = Pair::new();
    let (_client, mut server) = pair.request(extended("unlisted"));
    pair.write(&mut server, response(200)).unwrap();
    pair.read_head(&mut server);
    assert_eq!(answers(&server.receive), Answers::Connection);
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
    let (mut client, mut server) = pair.request(extended("unlisted"));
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
    let (mut client, mut server) = pair.request(extended("unlisted"));
    pair.datagram_to_server(0, b"early");
    server.send.forbid_datagrams().unwrap();
    aborted(&pair, &mut client, &mut server);
}

#[test]
fn a_stream_taken_before_its_head_is_known_leaves_the_datagrams_to_the_application() {
    let pair = Pair::new();
    let (_client, server) = pair.request(get());
    pair.datagram_to_server(0, b"early");
    <super::super::Part as TrackRequestStreams<Mine>>::request_head_given_up(
        &mut server_driver(&pair),
        server.id,
    );
    assert_eq!(answers(&server.receive), Answers::Application);
}

fn server_driver(pair: &Pair) -> core::cell::RefMut<'_, ConnectionDriver<Mine>> {
    pair.server.shared.driver.borrow_mut()
}
