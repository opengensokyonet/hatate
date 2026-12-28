//! WebTransport sessions between a client and a server that both list
//! WebTransport, on the in-memory layer: their declaration, the
//! requirements each role checks of the other, and their establishment or
//! rejection by the final response (draft-ietf-webtrans-http3-17 §3).
mod common;

use bytes::Bytes;
use common::{
    CLIENT_CONTROL, End, Locals, NoWt, Shared, Wt, bytes, complete, connect, connect_with_host,
    connect_with_scheme, default_pair, get, pair, read_response, receive, request_streams,
    reset_code, response, send, settle, wire_connect, write_response,
};
use hatate_connection::{
    ConnectionComposition, ConnectionDriver, ConnectionHandle, HeadersFrame, Http, LayerChoices,
    RequestStreamFrame,
    protocol::Fold,
    quic::{DatagramFrameLimits, QuicLayer},
    test_support::{MemoryLayer, MemoryLayerError, memory_layers},
};
use hatate_connection_datagram::{Config as DatagramConfig, SendHttpDatagramError};
use hatate_connection_extended_connect::{ConnectProtocolExt, Headers};
use hatate_connection_web_transport::{
    ClientRequirement, DeclareSessionError, ServerRequirement, Session, SessionState, Settings,
    WebTransportConnection,
};
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_web_transport::WtEnabled;
use iku_uri::Scheme;
use nitori_codec::EncodeInto as _;

struct DatagramsFirst;
hatate_connection::composition!(
    impl for DatagramsFirst: LayerChoices<MemoryLayer>,
    [
        Http,
        hatate_connection_datagram::Part,
        hatate_connection_extended_connect::Part,
        hatate_connection_web_transport::Part,
    ]
);

struct DatagramsLast;
hatate_connection::composition!(
    impl for DatagramsLast: LayerChoices<MemoryLayer>,
    [
        Http,
        hatate_connection_extended_connect::Part,
        hatate_connection_web_transport::Part,
        hatate_connection_datagram::Part,
    ]
);

#[test]
fn extended_connect_selection_is_independent_of_datagram_position_and_web_transport() {
    fn check<C: ConnectionComposition<Driver = C>>()
    where
        C::Protocol: Fold<C::Choices, (), Output = hatate_connection_extended_connect::Part>,
        ConnectionDriver<C>: Send,
        ConnectionHandle<Shared<C>>: ConnectProtocolExt,
    {
    }

    check::<DatagramsFirst>();
    check::<Wt>();
    check::<DatagramsLast>();
    check::<NoWt>();
}

#[test]
fn sessions_and_datagrams_can_be_borrowed_together_with_datagrams_last() {
    use hatate_connection_datagram::driver_declarations::StreamDatagrams;
    use hatate_connection_web_transport::driver_declarations::WebTransportSessions;
    use nitori_driver::{need::Mut, nitori_hetero::List};

    type Both = List![
        Mut<WebTransportSessions<MemoryLayer, nitori_sync::SyncShare>>,
        Mut<StreamDatagrams<MemoryLayer>>
    ];
    let (_client, server) = memory_layers();
    let mut driver = ConnectionDriver::<DatagramsLast>::new(server, Role::Server);
    assert_eq!(driver.lend::<Both, _>(|_| ()), Some(()));
}

#[test]
fn both_roles_declare_and_a_2xx_response_establishes_the_session() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, connect("/session"));
    let mut server_session = Session::declare(streams.server).unwrap();
    let mut client_session = Session::declare(streams.client).unwrap();
    assert_eq!(server_session.id(), client_session.id());
    assert_eq!(server_session.state(), SessionState::Declared);
    assert_eq!(client_session.state(), SessionState::Declared);

    write_response(&[&client, &server], &mut server_session, response(200));
    assert_eq!(server_session.state(), SessionState::Established);
    assert_eq!(read_response(&client, &server, &mut client_session), 200);
    assert_eq!(client_session.state(), SessionState::Established);

    // The HTTP datagrams of the session go both ways.
    send(
        &mut client_session.datagram_sender().clone(),
        Bytes::from_static(b"ping"),
    )
    .unwrap();
    let received = complete(
        &[&client, &server],
        receive(&mut server_session.datagram_receiver().clone()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(bytes(received), b"ping");
    send(
        &mut server_session.datagram_sender().clone(),
        Bytes::from_static(b"pong"),
    )
    .unwrap();
    let received = complete(
        &[&client, &server],
        receive(&mut client_session.datagram_receiver().clone()),
    )
    .unwrap()
    .unwrap();
    assert_eq!(bytes(received), b"pong");
}

#[test]
fn a_final_response_other_than_2xx_rejects_the_session_and_drops_its_datagrams() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, connect("/session"));
    let mut server_session = Session::declare(streams.server).unwrap();
    let mut client_session = Session::declare(streams.client).unwrap();
    // A datagram the client sends before the response waits for the
    // server's session.
    send(
        &mut client_session.datagram_sender().clone(),
        Bytes::from_static(b"early"),
    )
    .unwrap();
    settle(&client, &server);

    write_response(&[&client, &server], &mut server_session, response(404));
    assert_eq!(server_session.state(), SessionState::Rejected);
    assert!(
        complete(
            &[&client, &server],
            receive(&mut server_session.datagram_receiver().clone())
        )
        .unwrap()
        .is_none()
    );
    assert_eq!(
        send(
            &mut server_session.datagram_sender().clone(),
            Bytes::from_static(b"x")
        ),
        Err(SendHttpDatagramError::SendSideClosed)
    );

    assert_eq!(read_response(&client, &server, &mut client_session), 404);
    assert_eq!(client_session.state(), SessionState::Rejected);
    assert_eq!(
        send(
            &mut client_session.datagram_sender().clone(),
            Bytes::from_static(b"x")
        ),
        Err(SendHttpDatagramError::SendSideClosed)
    );

    // The connection keeps no session: another is declared.
    let streams = request_streams(&client, &server, connect("/again"));
    let server_session = Session::declare(streams.server).unwrap();
    let client_session = Session::declare(streams.client).unwrap();
    assert_eq!(server_session.state(), SessionState::Declared);
    assert_eq!(client_session.state(), SessionState::Declared);
}

#[test]
fn a_server_resets_a_second_session_with_h3_request_rejected() {
    let (client, server) = default_pair();
    let first = request_streams(&client, &server, connect("/first"));
    let _first = Session::declare(first.server).unwrap();
    let mut second = request_streams(&client, &server, connect("/second"));
    assert!(matches!(
        Session::declare(second.server),
        Err(DeclareSessionError::ExcessiveSession)
    ));
    let read = complete(
        &[&client, &server],
        second
            .client
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    assert_eq!(reset_code(read), ErrorCode::H3_REQUEST_REJECTED);
}

#[test]
fn a_client_declares_one_session_at_a_time() {
    let (client, server) = default_pair();
    let first = request_streams(&client, &server, connect("/first"));
    let first_session = Session::declare(first.client).unwrap();
    let second = request_streams(&client, &server, connect("/second"));
    let stream = second.client.send.id();
    let Err(DeclareSessionError::AnotherSession { request }) = Session::declare(second.client)
    else {
        panic!("expected another session");
    };
    // The two ends are given back as they were.
    assert_eq!(request.send.id(), stream);
    // Once the first session is dropped, the second is declared.
    drop(first_session);
    let session = Session::declare(request).unwrap();
    assert_eq!(session.state(), SessionState::Declared);
}

/// The client declares a session on a pair whose server is `server`, with
/// `prepare` run on the pair first, and gives the requirement it found
/// missing.
fn client_finds_missing(
    client: Locals,
    server: Locals,
    prepare: impl FnOnce(&End<Wt>),
) -> ServerRequirement {
    let (client, server) = pair(client, server);
    prepare(&client);
    let streams = request_streams(&client, &server, connect("/session"));
    let stream = streams.client.send.id();
    match Session::declare(streams.client) {
        Err(DeclareSessionError::ServerRequirementNotMet {
            requirement,
            request,
        }) => {
            assert_eq!(request.send.id(), stream);
            requirement
        }
        other => panic!("expected a missing requirement, got {:?}", other.err()),
    }
}

#[test]
fn a_client_checks_what_webtransport_requires_of_the_server() {
    assert_eq!(
        client_finds_missing(
            Locals::default(),
            Locals {
                web_transport: Settings { wt_enabled: None },
                ..Locals::default()
            },
            |_| {}
        ),
        ServerRequirement::WtEnabled
    );
    let without_h3_datagram = || Locals {
        datagram: DatagramConfig {
            h3_datagram: None,
            ..DatagramConfig::default()
        },
        ..Locals::default()
    };
    assert_eq!(
        client_finds_missing(Locals::default(), without_h3_datagram(), |_| {}),
        ServerRequirement::H3Datagram
    );
    // The client's own SETTINGS_H3_DATAGRAM counts too.
    assert_eq!(
        client_finds_missing(without_h3_datagram(), Locals::default(), |_| {}),
        ServerRequirement::H3Datagram
    );
    assert_eq!(
        client_finds_missing(Locals::default(), Locals::default(), |client| {
            client.layer.set_datagram_frame_limits(None);
        }),
        ServerRequirement::MaxDatagramFrameSize
    );
    assert_eq!(
        client_finds_missing(Locals::default(), Locals::default(), |client| {
            client.layer.set_peer_advertises_reset_stream_at(false);
        }),
        ServerRequirement::ResetStreamAt
    );
}

/// The server declares a session on a pair whose client is `client`, with
/// `prepare` run on the server first, and gives the requirement it found
/// missing, after checking that the stream was reset with
/// H3_MESSAGE_ERROR.
fn server_finds_missing(client: Locals, prepare: impl FnOnce(&End<Wt>)) -> ClientRequirement {
    let (client, server) = pair(client, Locals::default());
    prepare(&server);
    let mut streams = request_streams(&client, &server, connect("/session"));
    let Err(DeclareSessionError::ClientRequirementNotMet { requirement }) =
        Session::declare(streams.server)
    else {
        panic!("expected a missing requirement");
    };
    let read = complete(
        &[&client, &server],
        streams
            .client
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    assert_eq!(reset_code(read), ErrorCode::H3_MESSAGE_ERROR);
    requirement
}

#[test]
fn a_server_checks_what_webtransport_requires_of_the_client() {
    assert_eq!(
        server_finds_missing(
            Locals {
                datagram: DatagramConfig {
                    h3_datagram: None,
                    ..DatagramConfig::default()
                },
                ..Locals::default()
            },
            |_| {}
        ),
        ClientRequirement::H3Datagram
    );
    assert_eq!(
        server_finds_missing(Locals::default(), |server| {
            server.layer.set_datagram_frame_limits(None);
        }),
        ClientRequirement::MaxDatagramFrameSize
    );
    assert_eq!(
        server_finds_missing(Locals::default(), |server| {
            server.layer.set_peer_advertises_reset_stream_at(false);
        }),
        ClientRequirement::ResetStreamAt
    );
}

#[test]
fn a_peer_that_takes_only_empty_datagrams_meets_the_requirement() {
    let (client, server) = default_pair();
    for end in [&client, &server] {
        end.layer.set_datagram_frame_limits(DatagramFrameLimits {
            guaranteed: 0,
            peer: 0,
        });
    }
    let streams = request_streams(&client, &server, connect("/session"));
    assert!(Session::declare(streams.client).is_ok());
    assert!(Session::declare(streams.server).is_ok());
}

#[test]
fn a_layer_that_ended_is_not_taken_for_a_peer_that_lacks_support() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, connect("/session"));
    QuicLayer::close(&server.layer, ErrorCode::H3_NO_ERROR);
    // The drivers have not run since.
    assert!(matches!(
        Session::declare(streams.client),
        Err(DeclareSessionError::LayerEnded {
            error: MemoryLayerError,
            ..
        })
    ));
    assert!(matches!(
        Session::declare(streams.server),
        Err(DeclareSessionError::LayerEnded {
            error: MemoryLayerError,
            ..
        })
    ));
}

#[test]
fn a_server_that_did_not_send_its_own_settings_declares_no_session() {
    let without_h3_datagram = || Locals {
        datagram: DatagramConfig {
            h3_datagram: None,
            ..DatagramConfig::default()
        },
        ..Locals::default()
    };
    let without_wt_enabled = |wt_enabled| Locals {
        web_transport: Settings { wt_enabled },
        ..Locals::default()
    };
    for (server, missing) in [
        (without_wt_enabled(None), ServerRequirement::WtEnabled),
        (
            without_wt_enabled(Some(WtEnabled::new(false))),
            ServerRequirement::WtEnabled,
        ),
        (without_h3_datagram(), ServerRequirement::H3Datagram),
        (
            Locals {
                web_transport: Settings { wt_enabled: None },
                ..without_h3_datagram()
            },
            ServerRequirement::WtEnabled,
        ),
    ] {
        // What the client lacks as well is not looked at.
        let (client, server) = pair(Locals::default(), server);
        server.layer.set_peer_advertises_reset_stream_at(false);
        let mut streams = request_streams(&client, &server, connect("/session"));
        let Err(DeclareSessionError::ServerRequirementNotMet {
            requirement,
            mut request,
        }) = Session::declare(streams.server)
        else {
            panic!("expected a missing setting of the server");
        };
        assert_eq!(requirement, missing);
        // The request goes on, and the application can answer it.
        let ends = [&client, &server];
        complete(
            &ends,
            HeadersFrame(response(501))
                .encode_into(request.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        let read = complete(
            &ends,
            streams
                .client
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        );
        assert!(matches!(read, Ok(Some(RequestStreamFrame::Headers(_)))));
        assert!(
            streams
                .client
                .send
                .take::<hatate_connection::Http>()
                .value
                .finish()
                .is_ok()
        );
    }
}

#[test]
fn a_server_does_not_require_wt_enabled_of_the_client() {
    for wt_enabled in [None, Some(WtEnabled::new(false))] {
        let client = Locals {
            web_transport: Settings { wt_enabled },
            ..Locals::default()
        };
        let (client, server) = pair(client, Locals::default());
        let streams = request_streams(&client, &server, connect("/session"));
        let session = Session::declare(streams.server)
            .unwrap_or_else(|error| panic!("{wt_enabled:?}: {error:?}"));
        assert_eq!(session.state(), SessionState::Declared);
    }
}

#[test]
fn a_server_declares_a_session_only_once_the_client_settings_arrived() {
    // The client is the bare layer, which sends the request before its
    // SETTINGS.
    let (peer, layer) = memory_layers();
    let server = End::<Wt>::new(layer, Role::Server, Locals::default().list());
    server.poll_driver();
    let raw = peer.open_bidirectional();
    raw.send.write(&wire_connect());
    let mut request = complete(&[&server], server.handle.accept_request()).unwrap();
    let head = complete(
        &[&server],
        request
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    )
    .unwrap();
    assert!(matches!(head, Some(RequestStreamFrame::Headers(_))));

    let Err(DeclareSessionError::SettingsPending { request }) = Session::declare(request) else {
        panic!("expected the client's SETTINGS to be pending");
    };
    // The stream is as it was.
    assert_eq!(raw.send.stopped(), None);
    assert_eq!(raw.receive.reset_code(), None);

    let control = peer.open_unidirectional();
    control.write(&CLIENT_CONTROL);
    complete(&[&server], server.handle.peer_settings(|_| ())).unwrap();
    let session = Session::declare(request).unwrap();
    assert_eq!(session.state(), SessionState::Declared);
}

#[test]
fn a_request_that_is_not_extended_connect_is_not_a_session() {
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, get());
    let Err(DeclareSessionError::NotExtendedConnect { .. }) = Session::declare(streams.server)
    else {
        panic!("expected a request that is not extended CONNECT");
    };
    let Err(DeclareSessionError::NotExtendedConnect { .. }) = Session::declare(streams.client)
    else {
        panic!("expected a request that is not extended CONNECT");
    };
    // A client declares once it wrote the head.
    settle(&client, &server);
    let request = complete(&[&client, &server], client.handle.open_request()).unwrap();
    let Err(DeclareSessionError::NotExtendedConnect { .. }) = Session::declare(request) else {
        panic!("expected a request without a head");
    };
}

#[test]
fn a_request_of_another_scheme_than_https_is_not_a_session() {
    for scheme in ["http", "HTTP", "coap"] {
        let (client, server) = default_pair();
        let request = connect_with_scheme(Scheme::new(scheme.into()).unwrap(), "/session");
        let mut streams = request_streams(&client, &server, request);
        let Err(DeclareSessionError::SchemeNotHttps { request: refused }) =
            Session::declare(streams.server)
        else {
            panic!("{scheme}: expected the server to refuse the scheme");
        };
        let Err(DeclareSessionError::SchemeNotHttps { request }) = Session::declare(streams.client)
        else {
            panic!("{scheme}: expected the client to refuse the scheme");
        };
        // Both ends come back as they were: the server can still answer.
        (streams.server, streams.client) = (refused, request);
        complete(
            &[&client, &server],
            HeadersFrame(response(400))
                .encode_into(streams.server.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        let head = complete(
            &[&client, &server],
            streams
                .client
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        )
        .unwrap();
        assert!(matches!(head, Some(RequestStreamFrame::Headers(_))));
    }
}

#[test]
fn a_request_with_a_host_field_instead_of_the_authority_is_not_a_session() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server, connect_with_host("/session"));
    let Err(DeclareSessionError::MissingAuthority { request: refused }) =
        Session::declare(streams.server)
    else {
        panic!("expected the server to refuse the request");
    };
    let Err(DeclareSessionError::MissingAuthority { request }) = Session::declare(streams.client)
    else {
        panic!("expected the client to refuse the request");
    };
    // Both ends come back as they were: the server can still answer.
    (streams.server, streams.client) = (refused, request);
    let ends = [&client, &server];
    complete(
        &ends,
        HeadersFrame(response(400))
            .encode_into(streams.server.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    assert!(matches!(
        complete(
            &ends,
            streams
                .client
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
}

#[test]
fn a_session_may_have_a_host_field_beside_the_authority() {
    let (client, server) = default_pair();
    let mut request = connect_with_host("/session");
    request.pseudo = connect("/session").pseudo;
    let streams = request_streams(&client, &server, request);
    let _server = Session::declare(streams.server).unwrap();
    let _client = Session::declare(streams.client).unwrap();
}

#[test]
fn the_scheme_of_a_session_is_https_in_any_case() {
    let (client, server) = default_pair();
    let request = connect_with_scheme(Scheme::new("HttpS".into()).unwrap(), "/session");
    let streams = request_streams(&client, &server, request);
    let _server = Session::declare(streams.server).unwrap();
    let _client = Session::declare(streams.client).unwrap();
}

#[test]
fn cancelling_the_connect_head_does_not_allow_a_client_to_declare() {
    for accepted in [0, 1] {
        let (client, server) = default_pair();
        complete(&[&client, &server], client.handle.peer_settings(|_| ())).unwrap();
        client.layer.limit_next_write(accepted);
        let mut request = complete(&[&client], client.handle.open_request()).unwrap();
        let peer = server.layer.accept_bidirectional().unwrap();
        {
            let write = std::pin::pin!(
                HeadersFrame(connect("/session"))
                    .encode_into(request.send.part_mut::<hatate_connection::Http>())
            );
            assert!(common::poll(write).is_pending());
        }
        assert_eq!(peer.receive.read_available().len(), accepted);

        let id = request.send.id();
        let Err(DeclareSessionError::NotExtendedConnect { request }) = Session::declare(request)
        else {
            panic!("an incomplete CONNECT cannot start a session");
        };
        assert_eq!(request.send.id(), id);
        assert_eq!(request.receive.id(), id);
        assert_eq!(peer.receive.reset_code(), None);
        assert_eq!(peer.send.stopped(), None);
    }
}

#[test]
fn a_session_is_declared_before_the_final_response() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server, connect("/session"));
    complete(
        &[&client, &server],
        HeadersFrame(response(200))
            .encode_into(streams.server.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    // The server keeps the two ends it is given back, so that the client
    // reads the response.
    let Err(DeclareSessionError::FinalResponseReached {
        request: _server_request,
    }) = Session::declare(streams.server)
    else {
        panic!("expected the final response to be reached");
    };
    let read = complete(
        &[&client, &server],
        streams
            .client
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    )
    .unwrap();
    assert!(matches!(read, Some(RequestStreamFrame::Headers(_))));
    let Err(DeclareSessionError::FinalResponseReached { .. }) = Session::declare(streams.client)
    else {
        panic!("expected the final response to be reached");
    };
}

#[test]
fn a_failed_final_response_write_already_rules_out_a_declaration() {
    use hatate_connection::{WriteRequestStreamError, test_support::MemoryWriteError};

    for already_receiving in [false, true] {
        let (client, server) = default_pair();
        let mut streams = request_streams(&client, &server, connect("/session"));
        let id = streams.server.send.id();
        let _receiver = already_receiving.then(|| {
            streams
                .server
                .receive
                .part_mut::<hatate_connection_datagram::Part>()
                .share_receiver()
        });
        // The writer takes the final status before it tries to write the
        // HEADERS frame. STOP_SENDING makes that write fail.
        let code = ErrorCode::H3_REQUEST_CANCELLED;
        streams
            .client
            .receive
            .take::<hatate_connection::Http>()
            .value
            .stop_sending(code);
        let result = complete(
            &[&client, &server],
            HeadersFrame(response(200))
                .encode_into(streams.server.send.part_mut::<hatate_connection::Http>()),
        );
        let Err(WriteRequestStreamError::Stream { source }) = result else {
            panic!("expected the peer to stop the response");
        };
        assert_eq!(source.source, MemoryWriteError::Stopped { code });
        let Err(DeclareSessionError::FinalResponseReached { request }) =
            Session::declare(streams.server)
        else {
            panic!("the server already took the final response");
        };
        assert_eq!(request.send.id(), id);
        assert_eq!(request.receive.id(), id);
    }
}

#[test]
fn an_informational_response_still_allows_both_roles_to_declare() {
    let (client, server) = default_pair();
    let mut streams = request_streams(&client, &server, connect("/session"));
    complete(
        &[&client, &server],
        HeadersFrame(response(103))
            .encode_into(streams.server.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    let read = complete(
        &[&client, &server],
        streams
            .client
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    )
    .unwrap();
    assert!(matches!(read, Some(RequestStreamFrame::Headers(_))));
    let server_session = Session::declare(streams.server).unwrap();
    let client_session = Session::declare(streams.client).unwrap();
    assert_eq!(server_session.state(), SessionState::Declared);
    assert_eq!(client_session.state(), SessionState::Declared);
}

/// Ambiguous, and so a compile error, for a type that implements
/// [`WebTransportConnection`].
trait AmbiguousIfWebTransport<A> {
    fn some_item() {}
}
impl<T: ?Sized> AmbiguousIfWebTransport<()> for T {}
impl<T: WebTransportConnection> AmbiguousIfWebTransport<u8> for T {}

#[test]
fn a_connection_without_the_part_declares_no_session() {
    fn declares<S: WebTransportConnection>() {}
    declares::<Shared<DatagramsFirst>>();
    declares::<Shared<Wt>>();
    declares::<Shared<DatagramsLast>>();
    // `Session::declare` needs the bound, which this connection lacks.
    <Shared<NoWt> as AmbiguousIfWebTransport<_>>::some_item();
}

#[test]
fn the_error_codes_of_web_transport_are_known_with_its_part() {
    use hatate_wire_web_transport::{
        StreamErrorCode, WT_ALPN_ERROR, WT_BUFFERED_STREAM_REJECTED, WT_FLOW_CONTROL_ERROR,
        WT_REQUIREMENTS_NOT_MET, WT_SESSION_GONE,
    };
    let (client, _server) = default_pair();
    let [first, last] = [0, u32::MAX].map(|code| StreamErrorCode::new(code).http_code());
    for code in [
        WT_ALPN_ERROR,
        WT_BUFFERED_STREAM_REJECTED,
        WT_REQUIREMENTS_NOT_MET,
        WT_SESSION_GONE,
        WT_FLOW_CONTROL_ERROR,
        first,
        last,
        // Those of the other parts are known beside them.
        hatate_wire_datagram::H3_DATAGRAM_ERROR,
        ErrorCode::H3_GENERAL_PROTOCOL_ERROR,
        ErrorCode::new(sakuya_var_int::VarInt::from_u32(0x200)),
    ] {
        assert!(!client.handle.means_no_error(code), "{code:?}");
    }
    // The range of the codes of applications spans reserved ones, which
    // carry none.
    let first = first.value().get();
    let reserved = (first..first + 0x1f)
        .map(|value| ErrorCode::new(sakuya_var_int::VarInt::new(value).unwrap()))
        .find(|code| code.is_reserved())
        .expect("every 0x1f-th value is");
    assert!(client.handle.means_no_error(reserved));
}
