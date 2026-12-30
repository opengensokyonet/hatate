use super::*;

fn browser_connect() -> Headers {
    use hatate_connection::PseudoHeaders;
    use iku_semantics::token::Token;
    use nitori_driver::nitori_hetero::sum::Sum2;

    let mut head = connect("/wt");
    let PseudoHeaders::Request(Sum2::V1(request)) = &mut head.pseudo else {
        unreachable!()
    };
    request.protocol.value = Token::from_static("webtransport").unwrap();
    head
}

#[test]
fn draft02_still_requires_http_and_quic_datagrams() {
    for (datagram, missing) in [
        (DatagramConfig::default(), ClientRequirement::H3Datagram),
        (
            DatagramConfig::enabled(),
            ClientRequirement::MaxDatagramFrameSize,
        ),
    ] {
        let (client, server) = pair(
            Locals {
                datagram,
                ..Locals::default()
            },
            Locals::default(),
        );
        server.layer.set_peer_advertises_reset_stream_at(false);
        server.layer.set_datagram_frame_limits(None);
        let streams = request_streams(&client, &server, browser_connect());
        assert!(matches!(
            Session::declare_draft02(streams.server),
            Err(DeclareSessionError::ClientRequirementNotMet { requirement }) if requirement == missing
        ));
    }
}

#[test]
fn draft02_server_can_open_streams_and_reset_without_a_reliable_prefix() {
    use hatate_connection_web_transport::ResetError;
    use hatate_wire_web_transport::StreamErrorCode;
    use sakuya_var_int::VarInt;

    let (client, server) = default_pair();
    server.layer.set_peer_advertises_reset_stream_at(false);
    let streams = request_streams(&client, &server, browser_connect());
    let session = Session::declare_draft02(streams.server).unwrap();
    let mut stream = complete(&[&server], session.open_unidirectional()).unwrap();
    let code = StreamErrorCode::new(23);
    assert!(matches!(
        stream.reset_at(code, VarInt::from_u32(1)),
        Err(ResetError::UnsupportedOffset)
    ));
    let peer = client.layer.accept_unidirectional().unwrap();
    stream.reset_at(code, VarInt::ZERO).unwrap();
    assert_eq!(peer.reset_code(), Some(code.http_code()));
    assert_eq!(peer.reliable_size(), None);

    let bidi = complete(&[&server], session.open_bidirectional()).unwrap();
    let peer = client.layer.accept_bidirectional().unwrap();
    drop(bidi.send);
    assert_eq!(
        peer.receive.reset_code(),
        Some(StreamErrorCode::new(0).http_code())
    );
    assert_eq!(peer.receive.reliable_size(), None);

    let waiting = client.layer.open_bidirectional();
    waiting.send.write(&[0x40, 0x41, 0]);
    server.poll_driver();
    assert_eq!(waiting.receive.reset_code(), None);
    drop(session);
    server.poll_driver();
    assert_eq!(
        waiting.receive.reset_code(),
        Some(hatate_wire_web_transport::WT_SESSION_GONE)
    );
    assert_eq!(waiting.receive.reliable_size(), None);
}

#[test]
fn late_and_interrupted_browser_streams_receive_plain_resets() {
    use hatate_wire_web_transport::WT_SESSION_GONE;

    let (client, server) = default_pair();
    server.layer.set_peer_advertises_reset_stream_at(false);
    let streams = request_streams(&client, &server, browser_connect());
    drop(Session::declare_draft02(streams.server).unwrap());
    server.poll_driver();

    let late = client.layer.open_bidirectional();
    late.send.write(&[0x40, 0x41, 0]);
    let interrupted = client.layer.open_bidirectional();
    interrupted.send.write(&[0x40, 0x41, 0x40]);
    interrupted.send.end();
    server.poll_driver();

    assert_eq!(late.send.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(late.receive.reset_code(), Some(WT_SESSION_GONE));
    assert_eq!(late.receive.reliable_size(), None);
    assert_eq!(
        interrupted.receive.reset_code(),
        Some(ErrorCode::H3_STREAM_CREATION_ERROR)
    );
    assert_eq!(interrupted.receive.reliable_size(), None);
}

#[test]
fn local_datagrams_are_required_even_for_the_browser_handshake() {
    use hatate_connection::quic::LocalTransportError;
    let (client, server) = default_pair();
    let streams = request_streams(&client, &server, browser_connect());
    // Simulate a transport reporting a different local fact at declaration.
    client.layer.set_datagram_frame_limits(None);
    let Err(DeclareSessionError::LocalTransport {
        source: LocalTransportError::DatagramsDisabled,
        mut request,
    }) = Session::declare_draft02(streams.server)
    else {
        panic!("a local mismatch must return the request");
    };
    // The request was not reset and no session slot was consumed.
    complete(
        &[&client, &server],
        HeadersFrame(response(501)).encode_into(request.send.part_mut::<Http>()),
    )
    .unwrap();
}

#[test]
fn a_browser_only_server_needs_neither_reset_advertisement() {
    let (c, s) = memory_layers();
    c.set_peer_advertises_reset_stream_at(false);
    s.set_peer_advertises_reset_stream_at(false);
    let locals = || {
        Locals {
            web_transport: Settings::default(),
            ..Locals::default()
        }
        .list()
    };
    let client = End::<Wt>::new(c, Role::Client, locals());
    let server = End::<Wt>::new(s, Role::Server, locals());
    let streams = request_streams(&client, &server, browser_connect());
    let session = Session::declare_draft02(streams.server).unwrap();
    let send = complete(&[&server], session.open_unidirectional()).unwrap();
    let peer = client.layer.accept_unidirectional().unwrap();
    drop(send);
    assert!(peer.reset_code().is_some());
    assert_eq!(peer.reliable_size(), None);
}
