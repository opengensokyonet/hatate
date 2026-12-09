//! What a writer refuses to write: the frame is not written, and the writer
//! is as it was.
use super::*;
use crate::{head::test_support::section, request_reader::tests::headers_frame};

/// Writes `head` and expects the error `matches`, nothing written, and the
/// writer able to write the frames that follow.
macro_rules! refused {
    ($rig:expr, $open:expr, $head:expr, $error:pat) => {{
        let error = $rig.run($open.writer.write_headers(&$head)).unwrap_err();
        assert!(matches!(error, $error), "{error:?}");
        assert_eq!($open.written(), Vec::<u8>::new(), "nothing is written");
    }};
}

#[test]
fn data_before_the_head_is_refused_for_a_client_and_for_a_server() {
    let mut rig = Rig::new();
    for role in [Role::Client, Role::Server] {
        let mut open = rig.writer(role);
        let error = rig.run(open.writer.write_frame(data(b"x"))).unwrap_err();
        assert!(
            matches!(error, WriteRequestStreamError::DataBeforeHead),
            "{error:?}"
        );
        assert_eq!(open.written(), Vec::<u8>::new());
    }
    // An informational response is not the final one.
    let mut open = rig.writer(Role::Server);
    rig.run(open.writer.write_headers(&response(103, &[])))
        .unwrap();
    open.written();
    let error = rig.run(open.writer.write_frame(data(b"x"))).unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::DataBeforeHead),
        "{error:?}"
    );
    assert_eq!(open.written(), Vec::<u8>::new());
    // The writer still writes what is in order.
    rig.run(open.writer.write_headers(&response(200, &[])))
        .unwrap();
    rig.run(open.writer.write_frame(data(b"x"))).unwrap();
}

#[test]
fn no_frame_follows_the_trailers() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Client);
    rig.run(async {
        open.writer.write_headers(&get(&[])).await.unwrap();
        open.writer
            .write_headers(&trailers(&[("x-t", "v")]))
            .await
            .unwrap();
    });
    open.written();
    let error = rig.run(open.writer.write_frame(data(b"x"))).unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::FrameAfterTrailers),
        "{error:?}"
    );
    refused!(
        rig,
        open,
        trailers(&[("x-t", "v")]),
        WriteRequestStreamError::FrameAfterTrailers
    );
    // The message is complete, and may be finished.
    open.writer.finish().unwrap();
}

#[test]
fn no_headers_follow_the_head_of_a_connect_request_or_its_successful_response() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Client);
    rig.run(open.writer.write_headers(&connect())).unwrap();
    open.written();
    refused!(
        rig,
        open,
        trailers(&[]),
        WriteRequestStreamError::HeadersInTunnel
    );
    rig.run(open.writer.write_frame(data(b"x"))).unwrap();

    // The server learns the method of the request from the reader.
    let slot = MethodSlot::new();
    let head = headers_frame(&section(&[
        (":method", "CONNECT"),
        (":authority", "example.com:443"),
    ]));
    let (mut reader, _peer) = rig.reader_on_sharing(Role::Server, &head, &slot);
    rig.run(read_frame(&mut reader)).unwrap();
    let mut open = rig.writer_sharing(Role::Server, Some(slot));
    rig.run(open.writer.write_headers(&response(200, &[])))
        .unwrap();
    open.written();
    refused!(
        rig,
        open,
        trailers(&[]),
        WriteRequestStreamError::HeadersInTunnel
    );
    rig.run(open.writer.write_frame(data(b"x"))).unwrap();
    // An unsuccessful response is a message, with trailers.
    let slot = MethodSlot::new();
    slot.set(&Method::CONNECT);
    let mut open = rig.writer_sharing(Role::Server, Some(slot));
    rig.run(async {
        open.writer
            .write_headers(&response(404, &[]))
            .await
            .unwrap();
        open.writer
            .write_headers(&trailers(&[("x-t", "v")]))
            .await
            .unwrap();
    });
}

#[test]
fn pseudo_header_fields_must_be_those_of_the_position() {
    let mut rig = Rig::new();
    let mismatch = |expected, found| {
        move |error: &WriteRequestStreamError| {
            matches!(
                error,
                WriteRequestStreamError::MisplacedPseudoHeaders { source }
                    if source.expected == expected && source.found == found
            )
        }
    };
    // A server writes a response, not a request.
    let mut open = rig.writer(Role::Server);
    let error = rig.run(open.writer.write_headers(&get(&[]))).unwrap_err();
    assert!(
        mismatch(HeadersKind::Response, HeadersKind::Request)(&error),
        "{error:?}"
    );
    let error = rig
        .run(open.writer.write_headers(&trailers(&[])))
        .unwrap_err();
    assert!(
        mismatch(HeadersKind::Response, HeadersKind::Trailers)(&error),
        "{error:?}"
    );
    assert_eq!(open.written(), Vec::<u8>::new());
    // A client writes a request, not a response.
    let mut open = rig.writer(Role::Client);
    let error = rig
        .run(open.writer.write_headers(&response(200, &[])))
        .unwrap_err();
    assert!(
        mismatch(HeadersKind::Request, HeadersKind::Response)(&error),
        "{error:?}"
    );
    let error = rig
        .run(open.writer.write_headers(&trailers(&[])))
        .unwrap_err();
    assert!(
        mismatch(HeadersKind::Request, HeadersKind::Trailers)(&error),
        "{error:?}"
    );
    assert_eq!(open.written(), Vec::<u8>::new());
    // After the head, only trailers, which have no pseudo-header field.
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();
    open.written();
    for head in [get(&[]), response(200, &[])] {
        let found = head.pseudo.kind();
        let error = rig.run(open.writer.write_headers(&head)).unwrap_err();
        assert!(mismatch(HeadersKind::Trailers, found)(&error), "{error:?}");
    }
    assert_eq!(open.written(), Vec::<u8>::new());
    // A second final response is not trailers either.
    let mut open = rig.writer(Role::Server);
    rig.run(open.writer.write_headers(&response(200, &[])))
        .unwrap();
    open.written();
    let error = rig
        .run(open.writer.write_headers(&response(404, &[])))
        .unwrap_err();
    assert!(
        mismatch(HeadersKind::Trailers, HeadersKind::Response)(&error),
        "{error:?}"
    );
    assert_eq!(open.written(), Vec::<u8>::new());
}

#[test]
fn a_field_that_http3_does_not_carry_is_refused_not_removed() {
    let mut rig = Rig::new();
    let names = |error: &WriteRequestStreamError| match error {
        WriteRequestStreamError::ConnectionSpecificField { name } => {
            name.name().as_bytes().to_vec()
        }
        other => panic!("{other:?}"),
    };
    let mut open = rig.writer(Role::Client);
    for (field, name) in [
        ("connection", "connection"),
        ("proxy-connection", "proxy-connection"),
        ("keep-alive", "keep-alive"),
        ("transfer-encoding", "transfer-encoding"),
        ("upgrade", "upgrade"),
    ] {
        let head = get(&[("accept", "*/*"), (field, "x")]);
        let error = rig.run(open.writer.write_headers(&head)).unwrap_err();
        assert_eq!(names(&error), name.as_bytes());
    }
    // TE only with `trailers`, and in a request.
    let error = rig
        .run(open.writer.write_headers(&get(&[("te", "gzip")])))
        .unwrap_err();
    assert_eq!(names(&error), b"te");
    let error = rig
        .run(open.writer.write_headers(&get(&[("te", "trailers, gzip")])))
        .unwrap_err();
    assert_eq!(names(&error), b"te");
    assert_eq!(open.written(), Vec::<u8>::new());
    rig.run(open.writer.write_headers(&get(&[("te", "trailers")])))
        .unwrap();
    open.written();
    // Trailers have none either, TE included.
    for field in ["connection", "te"] {
        let error = rig
            .run(open.writer.write_headers(&trailers(&[(field, "trailers")])))
            .unwrap_err();
        assert_eq!(names(&error), field.as_bytes());
    }
    // Nor does a response, whose TE is none of a request's.
    let mut open = rig.writer(Role::Server);
    for field in ["connection", "te"] {
        let error = rig
            .run(
                open.writer
                    .write_headers(&response(200, &[(field, "trailers")])),
            )
            .unwrap_err();
        assert_eq!(names(&error), field.as_bytes());
    }
    assert_eq!(open.written(), Vec::<u8>::new());
}

#[test]
fn a_request_of_the_standard_form_does_not_have_the_method_connect() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Client);
    refused!(
        rig,
        open,
        standard(Method::CONNECT, &[]),
        WriteRequestStreamError::ConnectInStandardRequest
    );
    rig.run(open.writer.write_headers(&standard(Method::OPTIONS, &[])))
        .unwrap();
}

#[test]
fn a_request_with_a_protocol_needs_the_peer_to_have_enabled_it() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Client);
    refused!(
        rig,
        open,
        extended_connect(),
        WriteRequestStreamError::ExtendedConnectNotEnabled
    );
    // The same writer takes a request that is none.
    rig.run(open.writer.write_headers(&get(&[]))).unwrap();

    let mut open = rig.writer(Role::Client);
    open.writer.enable_extended_connect();
    rig.run(open.writer.write_headers(&extended_connect()))
        .unwrap();
    let written = open.written();
    assert!(
        written.windows(9).any(|window| window == b"websocket"),
        "{written:?}"
    );
}

#[test]
fn a_101_response_is_refused_and_the_other_informational_ones_are_not() {
    let mut rig = Rig::new();
    let mut open = rig.writer(Role::Server);
    refused!(
        rig,
        open,
        response(101, &[]),
        WriteRequestStreamError::SwitchingProtocols
    );
    for status in [100, 102, 103, 199] {
        rig.run(open.writer.write_headers(&response(status, &[])))
            .unwrap();
    }
    open.written();
    // Still before the final response.
    let error = rig.run(open.writer.write_frame(data(b"x"))).unwrap_err();
    assert!(
        matches!(error, WriteRequestStreamError::DataBeforeHead),
        "{error:?}"
    );
    refused!(
        rig,
        open,
        response(101, &[]),
        WriteRequestStreamError::SwitchingProtocols
    );
    rig.run(open.writer.write_headers(&response(204, &[])))
        .unwrap();
}
