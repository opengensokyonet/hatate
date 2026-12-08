//! The node of a request stream a client opened: reading the head of the
//! request, and then handing the request over or refusing it.
use bytes::Bytes;
use frunk_core::coproduct::Coproduct;
use hatate_wire::{
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{FrameType, RequestFrameType},
    stream::{
        ReceivedStream,
        class::ClientInitiatedBidirectional,
        codec::{ReadBidirectionalStreamError, ReceivedBidirectionalStream},
    },
};
use nitori_call::{LentAccess, OnReceiver, call};
use nitori_codec::{DecodeFrom, staged::MapIo};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanNeeds},
    export_needs,
    need::{Mut, OwnAddress, Ref, Requests},
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};

use crate::{
    codeless::{Answered, CodelessReceiveStream, StopOnDrop, StoppedOnDrop},
    error::ConnectionError,
    message::{SectionRead, read_section},
    peer::Parts,
    qpack_table::QpackTables,
    quic::{QuicLayer, ReceiveStream, SendStream},
    state::{Closing, Incoming, LocalSide, ReceivedRequestParts, RequestFrames},
    structure::{Connection, RequestAsk, RequestStart, RequestStream, WakePriority},
};

mod decode;

/// How reading a request stream ended without a request.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    /// A failure of the stream: the stream is abandoned with the code, and
    /// the connection goes on.
    Stream(ErrorCode),
    /// A failure of the connection.
    Connection(ConnectionError),
}

impl Refusal {
    /// What a failure of reading the stream calls for: the failure of the
    /// connection with its code if it has one; otherwise the stream itself
    /// failed or the peer abandoned it, which cancels the request
    /// ([RFC 9114 §4.1.1]).
    ///
    /// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
    fn of_read_failure(code: Option<ErrorCode>) -> Self {
        match code {
            Some(code) => Self::Connection(ConnectionError::RequestStream { code }),
            None => Self::Stream(ErrorCode::H3_REQUEST_CANCELLED),
        }
    }
}

/// Reads the start of the request stream `receive` and the HEADERS frame
/// that is its first frame, to the field section of the head of the request,
/// which is not decoded yet ([RFC 9114 §4.1]).
///
/// The stream ends up at the end of that frame, with its receiving end
/// stopping the peer with `on_drop` when it is dropped. When the request is
/// refused with an error of the stream, the receiving end has been stopped
/// with the code, as the code of the refusal, unless the stream failed or
/// ended, for the peer sends no more then.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
async fn read_head_section<Y: QuicLayer>(
    receive: Y::ReceiveStream,
    on_drop: StopOnDrop,
) -> Result<(RequestFrames<Y>, Bytes), Refusal> {
    type Stream<Y> = CodelessReceiveStream<<Y as QuicLayer>::ReceiveStream>;
    let start =
        <ReceivedBidirectionalStream<Parts, ClientInitiatedBidirectional, Stream<Y>, ()> as DecodeFrom<
            Stream<Y>,
            OnReceiver,
        >>::decode_from(CodelessReceiveStream::new(receive))
        .await;
    let start = match start {
        Ok(start) => start,
        // The request is incomplete: nothing of it arrived.
        Err(ReadBidirectionalStreamError::EndedBeforeType) => {
            return Err(Refusal::Stream(ErrorCode::H3_REQUEST_INCOMPLETE));
        }
        Err(error) => return Err(Refusal::of_read_failure(error.error_code())),
    };
    let mut frames = match start {
        // The first frame is one that no part has, which wire.md gives
        // up as a request stream: the request is turned away unprocessed
        // ([RFC 9114 §4.1.1]). This is not what RFC 9114 asks: a frame of
        // an unknown type MAY come on a request stream before, after or
        // between the frames of the message, and an endpoint MUST ignore
        // it ([RFC 9114 §4.1], [RFC 9114 §9]). A client that sends one
        // before HEADERS is turned away for it, and a retry brings the same
        // frame; reading on to the first known frame needs what wire.md
        // gives up ("this stream is no request stream") undone.
        //
        // [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
        // [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
        // [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
        ReceivedStream::Unknown(unknown) => {
            drop(unknown.map_io(|mut stream| {
                stream.stop_sending(ErrorCode::H3_REQUEST_REJECTED);
            }));
            return Err(Refusal::Stream(ErrorCode::H3_REQUEST_REJECTED));
        }
        ReceivedStream::Known(known) => match known.into_stream() {
            Coproduct::Inl(frames) => frames.map_io(|stream| StoppedOnDrop::new(stream, on_drop)),
            Coproduct::Inr(none) => match none {},
        },
    };
    if frames.frame().frame_type() != FrameType::Known(Coproduct::Inl(RequestFrameType::Headers)) {
        // The first frame of a request is HEADERS (RFC 9114 §4.1); DATA is
        // the one frame of a request stream the others do not rule out. The
        // connection closes, and with it the stream.
        frames.into_io().done();
        return Err(Refusal::Connection(ConnectionError::RequestWithoutHeaders));
    }
    let bytes = match read_section::<Y>(&mut frames).await {
        SectionRead::Section(bytes) => bytes,
        SectionRead::TooLarge => {
            return Err(refuse::<Y>(frames, ErrorCode::H3_MESSAGE_ERROR));
        }
        SectionRead::Failed(code) => {
            frames.into_io().done();
            return Err(Refusal::of_read_failure(code));
        }
    };
    Ok((frames, bytes))
}

/// Stops the peer from sending on the stream with `code`, as the refusal of
/// the request with it.
fn refuse<Y: QuicLayer>(frames: RequestFrames<Y>, code: ErrorCode) -> Refusal {
    frames.into_io().stop(code);
    Refusal::Stream(code)
}

#[export_needs]
impl<Y: QuicLayer + 'static, Q: Composition> CallKind<Q, RequestStream<Y>> for ReadRequest<Y> {
    type Needs = List![
        Mut<Closing>,
        Ref<LocalSide>,
        Mut<Incoming<Y>>,
        Mut<QpackTables>,
        OwnAddress<KeyAddress<Connection<Y>, RequestStream<Y>>>,
        Requests<NodeRequest<Connection<Y>, RequestStream<Y>>>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(start: &mut RequestStart<Y>) -> Self {
        // invariant: the node is started once, with its stream.
        let receive = start.receive.take().expect("the stream is taken once");
        let send = start.send.take().expect("the stream is taken once");
        ReadRequest::new(receive, send)
    }
}

/// Reads the head of the request on a bidirectional stream a client opened,
/// and then queues the request for the application to take over, or refuses
/// it, and asks its node to end ([RFC 9114 §4.1]).
///
/// The head is read here, and not when the application takes the request,
/// so that a client that is slow to send its head holds up no other request.
/// The reasons to refuse a request, and with what: a stream that ends
/// before its first frame is incomplete (H3_REQUEST_INCOMPLETE,
/// [RFC 9114 §4.1]); one that fails or that the peer resets is cancelled
/// (H3_REQUEST_CANCELLED, [RFC 9114 §4.1.1]); a first frame that no part of
/// the connection has is rejected as unprocessed (H3_REQUEST_REJECTED,
/// [RFC 9114 §4.1.1]); a field section above the limit, or a payload above
/// the limit of the payloads, is a message error as well
/// ([RFC 9114 §4.2.2], [RFC 9114 §10.5.1]); a head that is no valid message
/// is a message error (H3_MESSAGE_ERROR, [RFC 9114 §4.1.2]). A first frame
/// that is not HEADERS or not allowed on the stream, a frame cut short, and
/// a field section QPACK cannot decompress fail the connection. A request
/// whose head was read after a GOAWAY frame that names its stream was asked
/// for is turned away as well ([RFC 9114 §5.2]).
///
/// The head is decoded against the dynamic table of the decoder
/// ([`decode`]): a head that needs entries the peer's encoder has not sent
/// yet waits for them here, with its payload in memory ([RFC 9204 §2.2.1]).
/// A request refused with an error of the stream, or turned away, is a stream
/// this endpoint stops reading, which the peer's encoder is told of
/// ([RFC 9204 §4.4.2]); one that ended before its first frame is not.
///
/// A first frame that no part has is turned away although [RFC 9114 §4.1]
/// and [RFC 9114 §9] have the endpoint ignore such frames: this deviates
/// from them (see `read_head_section`).
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
/// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
/// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
/// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
/// [RFC 9114 §10.5.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-10.5.1
/// [RFC 9204 §2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1
/// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
#[call]
pub(crate) async fn read_request<
    Y: QuicLayer + 'static,
    W: CallFamily<C = ReadRequest<Y>, K = RequestStream<Y>, Q: Composition<Priority = WakePriority>>,
>(
    host: &mut impl LentAccess<Family = W>,
    receive: Y::ReceiveStream,
    mut send: Y::SendStream,
) {
    let id = receive.stream_id();
    // The application that takes the request does not need the rest of it
    // if it answers without reading all of it, and has abandoned the
    // request if it drops the body before it answered (RFC 9114 §4.1,
    // §4.1.1).
    let answered = Answered::default();
    let read = read_head_section::<Y>(receive, StopOnDrop::UnlessAnswered(answered.clone())).await;
    let outcome = match read {
        Ok((frames, section)) => decode::decode_head(host, id, frames, section).await,
        Err(refusal) => Err(refusal),
    };
    host.with(|mut view| {
        let list_pat![closing, local, incoming, tables, own, requests] = view.needs();
        match outcome {
            Ok((frames, head)) => {
                let parts = ReceivedRequestParts {
                    id,
                    head,
                    frames,
                    send,
                    answered,
                };
                // A GOAWAY frame may have been asked for since the stream
                // was accepted: the request it names are not processed
                // (RFC 9114 §5.2).
                if local.rejects(id) {
                    parts.reject();
                    tables.cancel_stream(closing, id);
                } else {
                    incoming.push(parts);
                }
            }
            Err(Refusal::Stream(code)) => {
                send.reset(code);
                // A stream that ended in the middle of nothing has no section
                // outstanding; any other this endpoint stops reading, or the
                // peer reset.
                if code != ErrorCode::H3_REQUEST_INCOMPLETE {
                    tables.cancel_stream(closing, id);
                }
            }
            Err(Refusal::Connection(error)) => closing.fail(error),
        }
        requests.push(NodeRequest::new(own.clone(), RequestAsk::End));
    });
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};
    use core::{
        future::Future,
        pin::Pin,
        task::{Context, Poll, Waker},
    };

    use frunk_core::coproduct::Coproduct;
    use hatate_wire::{
        Role,
        error_code::ErrorCode,
        frame::{FrameType, GoawayId, RequestFrameType},
    };
    use hatate_wire_qpack::QpackErrorCode;
    use iku_semantics::method::Method;
    use nitori_call::OnReceiver;
    use sakuya_var_int::VarInt;

    use crate::{
        ConnectionDriver,
        error::{ConnectionEnd, ConnectionError, SendGoawayError},
        quic::{BidirectionalStream, SendStream, StreamId},
        test_support::{MemoryBidirectionalStream, MemoryLayer, memory_layers},
    };

    /// A server, whose peer the test plays through the client's layer.
    struct Played {
        driver: ConnectionDriver<MemoryLayer>,
        end: Option<ConnectionEnd>,
        /// The layer of the server, to see how it closed.
        observer: MemoryLayer,
        client: MemoryLayer,
    }

    fn played(role: Role) -> Played {
        let (client, server) = memory_layers();
        let (own, peer) = match role {
            Role::Client => (client, server),
            Role::Server => (server, client),
        };
        Played {
            driver: ConnectionDriver::new(own.clone(), role),
            end: None,
            observer: own,
            client: peer,
        }
    }

    impl Played {
        /// Polls until nothing changes; whether the connection ended.
        fn settle(&mut self) -> bool {
            for _ in 0..30 {
                if self.end.is_some() {
                    break;
                }
                let polled =
                    Pin::new(&mut self.driver).poll(&mut Context::from_waker(Waker::noop()));
                if let Poll::Ready(end) = polled {
                    self.end = Some(end);
                }
            }
            self.end.is_some()
        }

        /// The code the connection closed its layer with, if it did.
        fn closed_with(&self) -> Option<ErrorCode> {
            self.observer.closed().map(|(by_this_end, code)| {
                assert!(by_this_end, "the connection closed it, not the peer");
                code
            })
        }

        /// Opens a request stream as the peer, with `bytes` written to it.
        fn request(&self, bytes: &[u8]) -> MemoryBidirectionalStream {
            let stream = self.client.open_bidirectional();
            stream.send.write(bytes);
            stream
        }
    }

    fn id_of(stream: &MemoryBidirectionalStream) -> StreamId {
        stream.send.stream_id()
    }

    /// The head of a HEADERS frame with a payload of `length` bytes, which
    /// must be less than 64.
    fn headers(length: u8) -> Vec<u8> {
        vec![0x01, length]
    }

    /// The payload of a HEADERS frame with the request of `GET
    /// https://example.com/`: a prefix with no dynamic table, and field lines
    /// of the static table.
    fn get_payload() -> Vec<u8> {
        let mut payload = vec![0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x0b];
        payload.extend(b"example.com");
        payload
    }

    fn headers_frame(payload: &[u8]) -> Vec<u8> {
        // The length in two bytes: the high bits 01, and the number.
        let length = u16::try_from(payload.len()).unwrap();
        assert!(length < 0x4000);
        let mut bytes = vec![0x01, 0x40 | u8::try_from(length >> 8).unwrap()];
        bytes.push(u8::try_from(length & 0xff).unwrap());
        bytes.extend(payload);
        bytes
    }

    // The type of a frame no part of the connection has, which is not
    // reserved ([RFC 9114 §7.2.8]) either.
    const UNKNOWN_FRAME: [u8; 3] = [0x2a, 0x01, b'a'];

    #[test]
    fn a_request_stream_whose_first_frame_is_unknown_is_rejected_unprocessed() {
        let mut played = played(Role::Server);
        let stream = played.request(&UNKNOWN_FRAME);
        assert!(!played.settle());
        assert_eq!(stream.send.stopped(), Some(ErrorCode::H3_REQUEST_REJECTED));
        assert_eq!(
            stream.receive.reset_code(),
            Some(ErrorCode::H3_REQUEST_REJECTED)
        );
        assert!(!played.driver.request_node_live(id_of(&stream)));
        assert!(played.driver.take_request().is_none());
        assert_eq!(
            played.closed_with(),
            None,
            "it is no failure of the connection"
        );
    }

    #[test]
    fn a_request_stream_that_ends_before_its_first_frame_is_incomplete() {
        let mut played = played(Role::Server);
        let empty = played.request(&[]);
        empty.send.end();
        // Reserved frames before it do not count as a first frame.
        let reserved = played.request(&[0x21, 0x01, b'a']);
        reserved.send.end();
        assert!(!played.settle());
        for stream in [&empty, &reserved] {
            assert_eq!(
                stream.receive.reset_code(),
                Some(ErrorCode::H3_REQUEST_INCOMPLETE)
            );
            assert!(!played.driver.request_node_live(id_of(stream)));
        }
        assert_eq!(played.closed_with(), None);
        assert!(played.driver.take_request().is_none());
    }

    #[test]
    fn a_frame_that_may_not_start_a_request_fails_the_connection() {
        // DATA, a type of HTTP/2, a type only a client receives or one of
        // the control stream: H3_FRAME_UNEXPECTED, whether the wire or the
        // connection says it.
        for first in [
            vec![0x00, 0x01, b'a'],
            vec![0x02, 0x00],
            vec![0x05, 0x01, 0x00],
            vec![0x04, 0x00],
            vec![0x07, 0x01, 0x00],
        ] {
            let mut played = played(Role::Server);
            let stream = played.request(&first);
            assert!(played.settle(), "the frame {first:?} fails the connection");
            assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
            assert!(
                matches!(
                    played.end,
                    Some(ConnectionEnd::Failed {
                        error: ConnectionError::RequestStream { .. }
                            | ConnectionError::RequestWithoutHeaders
                    })
                ),
                "{:?}",
                played.end
            );
            drop(stream);
        }
    }

    #[test]
    fn a_headers_frame_longer_than_the_payload_limit_is_turned_away_unread() {
        let mut played = played(Role::Server);
        // 65537 bytes, which is more than 4 times the limit of the field
        // sections, in a four-byte length; none of them is sent.
        let stream = played.request(&[0x01, 0x80, 0x01, 0x00, 0x01]);
        assert!(!played.settle());
        assert_eq!(stream.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
        assert_eq!(
            stream.receive.reset_code(),
            Some(ErrorCode::H3_MESSAGE_ERROR)
        );
        assert!(!played.driver.request_node_live(id_of(&stream)));
        assert_eq!(played.closed_with(), None);
    }

    #[test]
    fn a_headers_frame_longer_than_the_field_section_limit_is_still_read() {
        let mut played = played(Role::Server);
        // 16385 bytes: a field section over the limit may take that much
        // once it is compressed, so the payload is read to be decoded and
        // measured; none of it is sent yet, and the stream waits.
        let stream = played.request(&[0x01, 0x80, 0x00, 0x40, 0x01]);
        assert!(!played.settle());
        assert!(played.driver.request_node_live(id_of(&stream)));
        assert_eq!(stream.send.stopped(), None);
        assert_eq!(stream.receive.reset_code(), None);
    }

    #[test]
    fn a_field_section_within_the_limit_whose_encoding_is_longer_is_accepted() {
        use hatate_qpack::{
            field_line::FieldLine,
            section::{SectionPrefix, write_static_section},
            string_literal::StringLiteral,
        };
        let mut played = played(Role::Server);
        // A value of obs-text: each byte is 26 bits when Huffman-coded
        // (RFC 7541 Appendix B), so the payload is longer than the limit of
        // the field sections while the section, 6000 + 5 + 32 octets for the
        // field, is far below it.
        let value = vec![0xff_u8; 6000];
        let line = |name: &'static [u8], value: &'static [u8]| -> FieldLine<&[u8], &[u8]> {
            FieldLine::LiteralWithLiteralName {
                never_index: false,
                name: StringLiteral::raw(name).unwrap(),
                value: StringLiteral::raw(value).unwrap(),
            }
        };
        let mut lines = vec![
            line(b":method", b"GET"),
            line(b":scheme", b"https"),
            line(b":path", b"/"),
            line(b":authority", b"example.com"),
        ];
        lines.push(FieldLine::LiteralWithLiteralName {
            never_index: false,
            name: StringLiteral::raw(&b"x-obs"[..]).unwrap(),
            value: StringLiteral::huffman(&value[..]).unwrap(),
        });
        let mut payload = bytes::BytesMut::new();
        write_static_section(&mut payload, &SectionPrefix::default(), lines).unwrap();
        let length = u32::try_from(payload.len()).unwrap();
        assert!(
            length > crate::MAXIMUM_FIELD_SECTION_SIZE
                && length <= crate::MAXIMUM_FIELD_SECTION_PAYLOAD,
            "the payload is {length} octets"
        );
        let mut bytes = vec![0x01];
        bytes.extend((length | 0x8000_0000).to_be_bytes());
        bytes.extend(&payload);
        let stream = played.request(&bytes);
        assert!(!played.settle());
        let request = played.driver.take_request().expect("the request is queued");
        assert_eq!(request.id, id_of(&stream));
        assert_eq!(stream.send.stopped(), None);
    }

    #[test]
    fn a_stream_that_fails_or_is_reset_cancels_the_request() {
        let mut played = played(Role::Server);
        // Before the first byte, and in the middle of the payload.
        let reset_early = played.request(&[]);
        let mut sending = reset_early.send;
        crate::quic::SendStream::reset(&mut sending, ErrorCode::H3_INTERNAL_ERROR);
        let reset_early = BidirectionalStream {
            receive: reset_early.receive,
            send: sending,
        };
        let failed_late = played.request(&headers(10));
        failed_late.send.write(&[0x00, 0x00]);
        assert!(!played.settle());
        assert!(played.driver.request_node_live(id_of(&failed_late)));
        failed_late
            .send
            .fail_transport(ErrorCode::H3_INTERNAL_ERROR);
        assert!(!played.settle());
        for stream in [&reset_early, &failed_late] {
            assert_eq!(
                stream.receive.reset_code(),
                Some(ErrorCode::H3_REQUEST_CANCELLED)
            );
            assert!(!played.driver.request_node_live(id_of(stream)));
        }
        assert_eq!(
            played.closed_with(),
            None,
            "no code of the peer is the connection's"
        );
    }

    #[test]
    fn a_stream_that_ends_inside_a_frame_fails_the_connection() {
        // Inside the head of the frame, and inside its payload.
        for bytes in [vec![0x01], headers(10).into_iter().chain([0x00]).collect()] {
            let mut played = played(Role::Server);
            let stream = played.request(&bytes);
            stream.send.end();
            assert!(played.settle());
            assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_ERROR));
        }
    }

    #[test]
    fn a_head_that_arrives_late_holds_up_no_other_request() {
        let mut played = played(Role::Server);
        let slow = played.request(&headers(10));
        let quick = played.request(&UNKNOWN_FRAME);
        assert!(!played.settle());
        assert!(played.driver.request_node_live(id_of(&slow)));
        assert_eq!(
            quick.receive.reset_code(),
            Some(ErrorCode::H3_REQUEST_REJECTED)
        );
    }

    #[test]
    fn the_nodes_of_requests_that_are_turned_away_end() {
        const STREAMS: usize = 64;
        let mut played = played(Role::Server);
        let streams: Vec<MemoryBidirectionalStream> =
            (0..STREAMS).map(|_| played.request(&[])).collect();
        assert!(!played.settle());
        // Nothing of a frame arrived: every request keeps its node.
        assert!(
            streams
                .iter()
                .all(|stream| played.driver.request_node_live(id_of(stream)))
        );
        for (index, stream) in streams.iter().enumerate() {
            if index % 2 == 0 {
                stream.send.write(&UNKNOWN_FRAME);
            } else {
                stream.send.end();
            }
        }
        assert!(!played.settle());
        for (index, stream) in streams.iter().enumerate() {
            assert!(
                !played.driver.request_node_live(id_of(stream)),
                "the node of stream {index} ended"
            );
        }
    }

    #[test]
    fn a_server_that_said_goaway_turns_away_the_requests_it_names_and_above() {
        let mut played = played(Role::Server);
        played
            .driver
            .send_goaway(GoawayId::new(VarInt::from_u32(8)))
            .unwrap();
        // Streams 0, 4, 8, 12 of the client.
        let streams: Vec<MemoryBidirectionalStream> =
            (0..4).map(|_| played.request(&headers(10))).collect();
        assert!(!played.settle());
        for (stream, rejected) in streams.iter().zip([false, false, true, true]) {
            assert_eq!(
                stream.receive.reset_code(),
                rejected.then_some(ErrorCode::H3_REQUEST_REJECTED)
            );
            assert_eq!(
                stream.send.stopped(),
                rejected.then_some(ErrorCode::H3_REQUEST_REJECTED)
            );
            assert_eq!(played.driver.request_node_live(id_of(stream)), !rejected);
        }
        assert_eq!(played.closed_with(), None);
    }

    #[test]
    fn a_request_whose_first_frames_are_reserved_is_queued() {
        let mut played = played(Role::Server);
        // A reserved frame (RFC 9114 §7.2.8) before HEADERS.
        let mut bytes = vec![0x21, 0x01, b'a'];
        bytes.extend(headers_frame(&get_payload()));
        let stream = played.request(&bytes);
        assert!(!played.settle());
        let request = played.driver.take_request().expect("the request is queued");
        assert_eq!(request.id, id_of(&stream));
        assert_eq!(*request.head.method(), Method::GET);
        assert_eq!(stream.receive.reset_code(), None);
    }

    #[test]
    fn a_goaway_frame_turns_away_the_queued_requests_it_names_and_above() {
        let mut played = played(Role::Server);
        let payload = get_payload();
        // Streams 0, 4, 8 of the client, whose heads are read and wait.
        let streams: Vec<MemoryBidirectionalStream> = (0..3)
            .map(|_| played.request(&headers_frame(&payload)))
            .collect();
        assert!(!played.settle());
        played
            .driver
            .send_goaway(GoawayId::new(VarInt::from_u32(4)))
            .unwrap();
        assert!(!played.settle());
        for (stream, rejected) in streams.iter().zip([false, true, true]) {
            assert_eq!(
                stream.receive.reset_code(),
                rejected.then_some(ErrorCode::H3_REQUEST_REJECTED)
            );
            assert_eq!(
                stream.send.stopped(),
                rejected.then_some(ErrorCode::H3_REQUEST_REJECTED)
            );
        }
        let kept = played.driver.take_request().expect("stream 0 is kept");
        assert_eq!(kept.id, id_of(&streams[0]));
        assert!(played.driver.take_request().is_none());
    }

    #[test]
    fn a_request_whose_head_is_read_after_the_goaway_frame_is_turned_away() {
        let mut played = played(Role::Server);
        let payload = get_payload();
        let bytes = headers_frame(&payload);
        let (first, rest) = bytes.split_at(5);
        // The head of the request on stream 0 is half read when the GOAWAY
        // frame is asked for.
        let stream = played.request(first);
        assert!(!played.settle());
        played
            .driver
            .send_goaway(GoawayId::new(VarInt::from_u32(0)))
            .unwrap();
        stream.send.write(rest);
        assert!(!played.settle());
        assert_eq!(
            stream.receive.reset_code(),
            Some(ErrorCode::H3_REQUEST_REJECTED)
        );
        assert_eq!(stream.send.stopped(), Some(ErrorCode::H3_REQUEST_REJECTED));
        assert!(played.driver.take_request().is_none());
    }

    #[test]
    fn a_goaway_frame_may_not_name_a_stream_of_a_request_that_was_taken() {
        let mut played = played(Role::Server);
        let payload = get_payload();
        let taken = played.request(&headers_frame(&payload));
        assert!(!played.settle());
        let request = played.driver.take_request().expect("the request is queued");
        assert_eq!(request.id, id_of(&taken));
        // Stream 0 was taken: a GOAWAY frame with 0 would say it was not
        // processed.
        let zero = GoawayId::new(VarInt::from_u32(0));
        assert_eq!(
            played.driver.send_goaway(zero),
            Err(SendGoawayError::Accepted {
                id: zero,
                accepted: id_of(&taken),
            })
        );
        // The next stream is not.
        played
            .driver
            .send_goaway(GoawayId::new(VarInt::from_u32(4)))
            .unwrap();
    }

    #[test]
    fn a_client_fails_the_connection_when_the_server_opens_a_bidirectional_stream() {
        let mut played = played(Role::Client);
        let stream = played.request(&[]);
        assert!(played.settle());
        assert_eq!(
            played.end,
            Some(ConnectionEnd::Failed {
                error: ConnectionError::ServerBidirectionalStream
            })
        );
        assert_eq!(
            played.closed_with(),
            Some(ErrorCode::H3_STREAM_CREATION_ERROR)
        );
        drop(stream);
    }

    #[test]
    fn a_request_is_queued_with_its_head_and_the_frames_after_it() {
        let mut played = played(Role::Server);
        let mut bytes = headers_frame(&get_payload());
        // A DATA frame of one byte follows, and the end of the stream.
        bytes.extend([0x00, 0x01, b'x']);
        let stream = played.request(&bytes);
        stream.send.end();
        assert!(!played.settle());
        assert!(!played.driver.request_node_live(id_of(&stream)));
        let request = played.driver.take_request().expect("the request is queued");
        assert_eq!(request.id, id_of(&stream));
        assert_eq!(*request.head.method(), Method::GET);
        assert!(played.driver.take_request().is_none());
        // Neither end of the stream was touched, and the frames go on with
        // the DATA frame after the HEADERS frame.
        assert_eq!(stream.receive.reset_code(), None);
        assert_eq!(stream.send.stopped(), None);
        let mut frames = request.frames;
        let mut next = core::pin::pin!(frames.next_frame::<OnReceiver, _>());
        let Poll::Ready(Ok(Some(frame))) =
            next.as_mut().poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("the next frame is read at once");
        };
        assert_eq!(
            frame.frame_type(),
            FrameType::Known(Coproduct::Inl(RequestFrameType::Data))
        );
        assert_eq!(frame.length().get().get(), 1);
        assert_eq!(played.closed_with(), None);
    }

    #[test]
    fn requests_are_queued_in_the_order_their_heads_were_read() {
        let mut played = played(Role::Server);
        let payload = get_payload();
        let first = played.request(&headers(u8::try_from(payload.len()).unwrap()));
        let second = played.request(&headers_frame(&payload));
        let third = played.request(&headers_frame(&payload));
        assert!(!played.settle());
        // The first is held up for its payload; the others are read.
        first.send.write(&payload);
        assert!(!played.settle());
        let ids: Vec<_> = core::iter::from_fn(|| played.driver.take_request())
            .map(|request| request.id)
            .collect();
        assert_eq!(ids, [id_of(&second), id_of(&third), id_of(&first)]);
    }

    #[test]
    fn a_field_section_qpack_cannot_decompress_fails_the_connection() {
        let mut played = played(Role::Server);
        // An Encoded Insert Count of 257, above the 256 that a table of the
        // largest capacity (4096, 128 entries) can have encoded.
        let _stream = played.request(&headers_frame(&[0xff, 0x02, 0x00, 0x80]));
        assert!(played.settle());
        assert!(
            matches!(
                played.end,
                Some(ConnectionEnd::Failed {
                    error: ConnectionError::FieldSectionDecompression { .. }
                })
            ),
            "{:?}",
            played.end
        );
        assert_eq!(
            played.closed_with(),
            Some(QpackErrorCode::DecompressionFailed.into())
        );
    }

    #[test]
    fn a_head_that_is_no_valid_message_is_a_message_error_of_the_stream() {
        let mut played = played(Role::Server);
        // `:scheme` and `:path`, and no `:method`.
        let stream = played.request(&headers_frame(&[0x00, 0x00, 0xd7, 0xc1]));
        assert!(!played.settle());
        assert_eq!(stream.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
        assert_eq!(
            stream.receive.reset_code(),
            Some(ErrorCode::H3_MESSAGE_ERROR)
        );
        assert!(!played.driver.request_node_live(id_of(&stream)));
        assert_eq!(played.closed_with(), None);
    }

    #[test]
    fn an_extended_connect_is_malformed_without_the_setting_that_allows_it() {
        let mut played = played(Role::Server);
        let payload = crate::head::test_support::section(&[
            (":method", "CONNECT"),
            (":protocol", "websocket"),
            (":scheme", "https"),
            (":authority", "example.com"),
            (":path", "/chat"),
        ]);
        let stream = played.request(&headers_frame(&payload));
        assert!(!played.settle());
        assert_eq!(stream.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
        assert_eq!(
            stream.receive.reset_code(),
            Some(ErrorCode::H3_MESSAGE_ERROR)
        );
        assert!(played.driver.take_request().is_none());
        assert_eq!(played.closed_with(), None);
    }

    #[test]
    fn a_field_section_that_decodes_to_more_than_the_limit_is_malformed() {
        let mut played = played(Role::Server);
        // The payload is within the limit, and the fields it holds are not: a
        // field of the static table is a byte, and its size 41.
        let mut payload = get_payload();
        payload.extend(core::iter::repeat_n(0xdd, 420));
        // A length of two bytes: the high bits 01, and the number.
        let length = u16::try_from(payload.len()).unwrap();
        let mut bytes = vec![0x01, 0x40 | u8::try_from(length >> 8).unwrap()];
        bytes.push(u8::try_from(length & 0xff).unwrap());
        bytes.extend(&payload);
        let stream = played.request(&bytes);
        assert!(!played.settle());
        assert_eq!(stream.send.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
        assert_eq!(
            stream.receive.reset_code(),
            Some(ErrorCode::H3_MESSAGE_ERROR)
        );
        assert_eq!(played.closed_with(), None);
    }
}
