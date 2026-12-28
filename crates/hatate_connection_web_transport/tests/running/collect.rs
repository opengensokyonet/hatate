//! Collect a single response field, including its original representation.
use crate::common::{
    Request, Wt, complete, connect, default_pair, get, poll, receive, request_streams, response,
    send, stop_code,
};
use bytes::Bytes;
use hatate_connection::{
    BuildHeaders, Data, HeadersFrame, PseudoHeaders, ReceivedFieldLine, ReleasedReceiveStream,
    RequestStreamFrame, RequestStreamRole, test_support::MemoryReadError,
};
use hatate_connection_extended_connect::{Headers, RequestPseudoHeaders};
use hatate_connection_web_transport::{
    DeclareSessionError, ReadResponseError, Session, WriteResponseError,
};
use hatate_qpack::field_line::FieldLine as WireFieldLine;
use hatate_wire::error_code::ErrorCode;
use iku_capsule::CapsuleMessageFieldError;
use iku_semantics::{
    field::{FieldLine, FieldName, FieldValue, WithIndexing},
    head::ResponseControl,
    status::StatusCode,
};
use iku_uri::Authority;
use nitori_codec::EncodeInto as _;
use nitori_io::{calls::ReadToEndHostExt as _, prelude::*};
use std::pin::pin;

struct OneLine<const PROTOCOL_ONLY: bool> {
    status: StatusCode,
    field: Option<ReceivedFieldLine<()>>,
}

impl<const PROTOCOL_ONLY: bool> ResponseControl for OneLine<PROTOCOL_ONLY> {
    fn status(&self) -> StatusCode {
        self.status
    }
}

impl<const PROTOCOL_ONLY: bool> BuildHeaders for OneLine<PROTOCOL_ONLY> {
    type Request = RequestPseudoHeaders;
    type Line = ReceivedFieldLine<()>;
    type Output = Self;
    type Error = &'static str;

    fn begin(start: Self::Start) -> Result<Self, Self::Error> {
        let PseudoHeaders::Response(status) = start else {
            return Err("expected a response");
        };
        Ok(Self {
            status: status.value,
            field: None,
        })
    }

    fn push(&mut self, field: Self::Line) -> Result<(), Self::Error> {
        if PROTOCOL_ONLY && field.line.name.as_bytes() != b"wt-protocol" {
            return Ok(());
        }
        if self.field.is_some() {
            return Err("no room for another field");
        }
        self.field = Some(field);
        Ok(())
    }

    fn finish(self, _: Option<WithIndexing<Authority>>) -> Result<Self, Self::Error> {
        Ok(self)
    }
}

fn line(name: &'static str, value: &'static str) -> FieldLine {
    FieldLine::with_default_indexing(
        FieldName::from_static(name).unwrap(),
        FieldValue::from_static(value).unwrap(),
    )
}

#[test]
fn selecting_the_protocol_skips_fields_on_both_sides() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let mut offer = connect("/chat");
    offer
        .fields
        .append(line("wt-available-protocols", r#""chat-v1""#));
    let request = request_streams(&client, &server, offer);
    let local = Session::declare(request.client).unwrap();
    let remote = Session::declare(request.server).unwrap();
    let mut head = response(200);
    head.fields.append(line("x-before", "first"));
    head.fields.append(line("wt-protocol", r#""chat-v1""#));
    head.fields.append(line("x-after", "last"));
    let _session = crate::common::running(complete(&ends, remote.write_response(head)).unwrap());

    let read = complete(&ends, local.read_response::<OneLine<true>>()).unwrap();
    let _local = crate::common::running(read.handshake);
    let selected = read.headers.unwrap();
    assert_eq!(selected.status().get(), 200);
    let field = selected.field.unwrap();
    assert_eq!(field.line.name.as_bytes(), b"wt-protocol");
    assert_eq!(field.line.value.as_bytes(), br#""chat-v1""#);
    assert!(matches!(
        field.wire,
        WireFieldLine::LiteralWithLiteralName { .. }
    ));
}

#[test]
fn running_out_of_room_during_push_preserves_the_rejection_body() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let request = request_streams(&client, &server, connect("/missing"));
    let local = Session::declare(request.client).unwrap();
    let remote = Session::declare(request.server).unwrap();
    let mut head = response(404);
    head.fields.append(line("x-first", "one"));
    head.fields.append(line("x-second", "two"));
    head.fields.append(line("content-length", "7"));
    head.fields.append(line("content-type", "text/plain"));
    let mut remote =
        crate::common::rejected(complete(&ends, remote.write_response(head)).unwrap(), 404);
    {
        let mut writer = remote.connect_stream().unwrap().writer;
        complete(&ends, Data(*b"missing").encode_into(&mut writer)).unwrap();
    }
    remote.finish().unwrap();

    let read = complete(&ends, local.read_response::<OneLine<false>>()).unwrap();
    assert!(matches!(read.headers, Err("no room for another field")));
    let mut local = crate::common::rejected(read.handshake, 404);
    let mut reader = local.connect_stream().unwrap().reader;
    let mut data = std::pin::pin!(reader.data_stream().unwrap());
    let mut body = Vec::new();
    complete(&ends, data.as_mut().read_to_end(&mut body)).unwrap();
    assert_eq!(body, b"missing");
}

fn forbidden() -> [(FieldLine, CapsuleMessageFieldError); 2] {
    [
        (
            line("content-length", "0"),
            CapsuleMessageFieldError::ContentLength,
        ),
        (
            line("content-type", "text/plain"),
            CapsuleMessageFieldError::ContentType,
        ),
    ]
}

fn returned<R: RequestStreamRole>(
    request: Request<Wt, R>,
    expected: CapsuleMessageFieldError,
) -> Request<Wt, R> {
    let id = request.send.id();
    let Err(DeclareSessionError::ForbiddenField { request, source }) = Session::declare(request)
    else {
        panic!("expected the request back with a capsule field error")
    };
    assert_eq!(source, expected);
    assert_eq!(request.send.id(), id);
    assert!(
        request
            .send
            .part::<hatate_connection::Http>()
            .is_paired_with(request.receive.part::<hatate_connection::Http>())
    );
    request
}

#[test]
fn a_forbidden_field_returns_both_requests_and_takes_neither_session_slot() {
    for (field, expected) in forbidden() {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        let mut ordinary = get();
        ordinary.fields.append(field.clone());
        let http = request_streams(&client, &server, ordinary);
        assert!(matches!(
            Session::declare(http.client),
            Err(DeclareSessionError::NotExtendedConnect { .. })
        ));

        let mut offer = connect("/invalid");
        offer.fields.append(field);
        let request = request_streams(&client, &server, offer);
        let mut local = returned(request.client, expected);
        let mut remote = returned(request.server, expected);
        let next = request_streams(&client, &server, connect("/valid"));
        let _client_session = Session::declare(next.client).unwrap();
        let _server_session = Session::declare(next.server).unwrap();

        // The original pair can still carry an ordinary HTTP rejection.
        complete(
            &ends,
            HeadersFrame(response(404))
                .encode_into(remote.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        assert!(matches!(
            complete(&ends, local.receive.part_mut::<hatate_connection::Http>().next_frame::<Headers>()),
            Ok(Some(RequestStreamFrame::Headers(head)))
                if matches!(&head.as_ref().unwrap().pseudo, PseudoHeaders::Response(status) if status.value.get() == 404)
        ));
    }
}

#[test]
fn the_server_can_correct_a_success_response_before_any_bytes_are_written() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let request = request_streams(&client, &server, connect("/correct"));
    let local = Session::declare(request.client).unwrap();
    let mut remote = Session::declare(request.server).unwrap();
    for (field, expected) in forbidden() {
        let mut head = response(200);
        head.fields.append(field);
        let Err(hatate_connection_web_transport::ResponseError::Retry {
            source: WriteResponseError::ForbiddenField { source },
            session,
        }) = complete(&ends, remote.write_response(head))
        else {
            panic!("expected invalid field")
        };
        assert_eq!(source, expected);
        remote = session;
    }
    let mut corrected = response(200);
    corrected.fields.append(line("x-corrected", "yes"));
    let _remote =
        crate::common::running(complete(&ends, remote.write_response(corrected)).unwrap());
    let read = complete(&ends, local.read_response::<OneLine<false>>()).unwrap();
    let _local = crate::common::running(read.handshake);
    let received = read.headers.unwrap();
    assert_eq!(received.status().get(), 200);
    assert_eq!(received.field.unwrap().line.name.as_bytes(), b"x-corrected");
}

fn invalid_success<const PROTOCOL_ONLY: bool>(
    field: FieldLine,
    expected: CapsuleMessageFieldError,
) {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let mut request = request_streams(&client, &server, connect("/invalid-response"));
    let local = Session::declare(request.client).unwrap();
    let mut receiver = local.datagram_receiver().clone();
    let mut sender = request
        .server
        .send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let mut marker = request_streams(&client, &server, connect("/marker"));
    let mut marker_tx = marker
        .server
        .send
        .part_mut::<hatate_connection_datagram::Part>()
        .share_sender();
    let mut marker_rx = marker
        .client
        .receive
        .part_mut::<hatate_connection_datagram::Part>()
        .share_receiver();

    assert_eq!(local.id().get().get(), 0);
    let early = server.layer.open_unidirectional();
    early.write(&[0x40, 0x54, 0, b'x']);
    send(&mut sender, Bytes::from_static(b"early")).unwrap();
    send(&mut marker_tx, Bytes::from_static(b"marker")).unwrap();
    // The second HTTP datagram puts the first one before the response.
    assert_eq!(
        complete(&ends, receive(&mut marker_rx)).unwrap(),
        Some(Bytes::from_static(b"marker"))
    );
    let copy = local.share();
    let mut waiting = pin!(copy.accept_unidirectional());
    assert!(poll(waiting.as_mut()).is_pending());
    assert!(poll(pin!(receive(&mut receiver))).is_pending());
    assert_eq!(early.stopped(), None);

    // The generic HTTP writer has no knowledge of the capsule handshake.
    let mut head = response(200);
    head.fields.append(line("x-first", "one"));
    head.fields.append(line("x-second", "two"));
    head.fields.append(field);
    complete(
        &ends,
        HeadersFrame(head).encode_into(request.server.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    assert!(matches!(
        complete(&ends, local.read_response::<OneLine<PROTOCOL_ONLY>>()),
        Err(hatate_connection_web_transport::ResponseError::Terminated {
            source: ReadResponseError::ForbiddenField { source }
        }) if source == expected
    ));

    assert!(complete(&ends, receive(&mut receiver)).unwrap().is_none());
    assert!(matches!(
        poll(waiting.as_mut()),
        std::task::Poll::Ready(Err(hatate_connection_web_transport::StreamsEndedError))
    ));
    assert_eq!(
        early.stopped(),
        Some(hatate_wire_web_transport::WT_SESSION_GONE)
    );
    let ReleasedReceiveStream::Frames(frames) = request
        .server
        .receive
        .take::<hatate_connection::Http>()
        .value
        .into_stream()
        .unwrap()
    else {
        panic!("the server already read the CONNECT request")
    };
    let mut stream = frames.into_io();
    let mut left = Vec::new();
    let read = poll(std::pin::pin!(
        std::pin::Pin::new(&mut stream).read(&mut left)
    ));
    assert!(matches!(
        read,
        std::task::Poll::Ready(Err(MemoryReadError::Reset {
            code: ErrorCode::H3_MESSAGE_ERROR
        }))
    ));
    assert_eq!(
        stop_code(
            &mut request
                .server
                .send
                .take::<hatate_connection::Http>()
                .value
                .into_stream()
        ),
        Some(ErrorCode::H3_MESSAGE_ERROR)
    );
}

#[test]
fn a_forbidden_field_takes_priority_over_filtering_and_local_collection_failure() {
    for (field, expected) in forbidden() {
        invalid_success::<true>(field.clone(), expected);
        invalid_success::<false>(field, expected);
    }
}
