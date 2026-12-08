//! The node of a request stream a client opened: reading the head of the
//! request, and then handing the request over or refusing it.
use bytes::BytesMut;
use frunk_core::coproduct::Coproduct;
use hatate_wire::{
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{FrameType, RequestFrameType},
    stream::{
        FrameStream, ReceivedStream,
        class::ClientInitiatedBidirectional,
        codec::{ReadBidirectionalStreamError, ReceivedBidirectionalStream},
        kind::RequestStreamKind,
    },
};
use nitori_call::{LentAccess, OnReceiver, ReceiverAccess, call};
use nitori_codec::{DecodeFrom, DecodeOn, staged::MapIo};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanNeeds},
    export_needs,
    need::{Mut, OwnAddress, Requests},
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use nitori_io::{
    Read,
    calls::{ReadToEndError, ReadToEndExt as _},
};

use crate::{
    codeless::{CodelessReceiveStream, StoppedOnDrop},
    error::ConnectionError,
    head,
    peer::Parts,
    quic::{QuicLayer, ReceiveStream, SendStream},
    state::{Closing, Incoming, ReceivedRequestParts},
    structure::{Connection, RequestAsk, RequestStart, RequestStream, WakePriority},
};

/// The bytes of a field section: what is left of the payload of a HEADERS
/// frame.
struct FieldSectionBytes(BytesMut);

/// Why the bytes of a field section could not be read.
#[derive(Debug)]
struct FieldSectionBytesError<E>(ReadToEndError<E>);

/// The code of the failure of the payload, which is the failure of the
/// connection when the stream ended inside the frame ([RFC 9114 §7.1]).
///
/// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for FieldSectionBytesError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        self.0.host_error().and_then(ErrorCodeOf::error_code)
    }
}

impl<S> DecodeOn<S> for FieldSectionBytes
where
    S: ReceiverAccess<Family: Read<Metadata = ()>>,
{
    type Error = FieldSectionBytesError<<S::Family as Read>::Error>;

    async fn decode_on(io: &mut S) -> Result<Self, Self::Error> {
        let mut bytes = BytesMut::new();
        io.read_to_end(&mut bytes)
            .await
            .map_err(FieldSectionBytesError)?;
        Ok(Self(bytes))
    }
}

/// The frames of a request stream as its head is read.
type ReadFrames<Y> = FrameStream<
    Parts,
    RequestStreamKind,
    CodelessReceiveStream<<Y as QuicLayer>::ReceiveStream>,
    (),
>;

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
/// that is its first frame, to the head of the request ([RFC 9114 §4.1]).
///
/// The stream ends up at the end of that frame. When the request is refused
/// with an error of the stream, the receiving end has been stopped with the
/// code, as the code of the refusal, unless the stream failed or ended, for
/// the peer sends no more then.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
async fn read_head<Y: QuicLayer>(
    receive: Y::ReceiveStream,
) -> Result<(ReadFrames<Y>, iku_semantics::head::RequestHead), Refusal> {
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
        // ([RFC 9114 §4.1.1]).
        ReceivedStream::Unknown(unknown) => {
            drop(unknown.map_io(|mut stream| {
                stream.stop_sending(ErrorCode::H3_REQUEST_REJECTED);
            }));
            return Err(Refusal::Stream(ErrorCode::H3_REQUEST_REJECTED));
        }
        ReceivedStream::Known(known) => match known.into_stream() {
            Coproduct::Inl(frames) => frames,
            Coproduct::Inr(none) => match none {},
        },
    };
    let frame = frames.frame();
    if frame.frame_type() != FrameType::Known(Coproduct::Inl(RequestFrameType::Headers)) {
        // The first frame of a request is HEADERS (RFC 9114 §4.1); DATA is
        // the one frame of a request stream the others do not rule out.
        return Err(Refusal::Connection(ConnectionError::RequestWithoutHeaders));
    }
    let mut payload = frame.into_payload();
    let maximum = u64::from(crate::MAXIMUM_FIELD_SECTION_SIZE);
    if payload.remaining() > maximum {
        drop(payload);
        frames.into_io().stop_sending(ErrorCode::H3_EXCESSIVE_LOAD);
        return Err(Refusal::Stream(ErrorCode::H3_EXCESSIVE_LOAD));
    }
    let bytes = match payload
        .decode_to_end::<FieldSectionBytes, OnReceiver>()
        .await
    {
        Ok(FieldSectionBytes(bytes)) => bytes,
        Err(error) => return Err(Refusal::of_read_failure(error.error_code())),
    };
    let decoded = head::decode_request_head(
        bytes.freeze(),
        usize::try_from(maximum).unwrap_or(usize::MAX),
    );
    match decoded {
        // This endpoint does not send SETTINGS_ENABLE_CONNECT_PROTOCOL, so a
        // request with `:protocol` is malformed ([RFC 8441 §4], [RFC 9220
        // §3]).
        //
        // [RFC 8441 §4]: https://www.rfc-editor.org/rfc/rfc8441.html#section-4
        // [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
        Ok(head) if head.protocol().is_some() => {
            frames.into_io().stop_sending(ErrorCode::H3_MESSAGE_ERROR);
            Err(Refusal::Stream(ErrorCode::H3_MESSAGE_ERROR))
        }
        Ok(head) => Ok((frames, head)),
        Err(error) if error.fails_connection() => Err(Refusal::Connection(
            ConnectionError::FieldSectionDecompression,
        )),
        Err(error) => {
            // A section over the limit is excessive load, as a payload over
            // it is.
            let code = error.error_code().unwrap_or(ErrorCode::H3_EXCESSIVE_LOAD);
            frames.into_io().stop_sending(code);
            Err(Refusal::Stream(code))
        }
    }
}

#[export_needs]
impl<Y: QuicLayer + 'static, Q: Composition> CallKind<Q, RequestStream<Y>> for ReadRequest<Y> {
    type Needs = List![
        Mut<Closing>,
        Mut<Incoming<Y>>,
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
/// [RFC 9114 §4.1.1]); a field section above the limit is excessive load
/// (H3_EXCESSIVE_LOAD, [RFC 9114 §4.2.2]); a head that is no valid message
/// is a message error (H3_MESSAGE_ERROR, [RFC 9114 §4.1.2]). A first frame
/// that is not HEADERS or not allowed on the stream, a frame cut short, and
/// a field section QPACK cannot decompress fail the connection.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
/// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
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
    let outcome = read_head::<Y>(receive).await;
    host.with(|mut view| {
        let list_pat![closing, incoming, own, requests] = view.needs();
        match outcome {
            Ok((frames, head)) => incoming.push(ReceivedRequestParts {
                id,
                head,
                // The application that takes the request does not need the
                // rest of it, if it drops the body before it ended
                // (RFC 9114 §4.1.1).
                frames: frames.map_io(|stream| StoppedOnDrop::new(stream, ErrorCode::H3_NO_ERROR)),
                send,
            }),
            Err(Refusal::Stream(code)) => send.reset(code),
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
        error::{ConnectionEnd, ConnectionError},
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
    fn a_headers_frame_longer_than_the_limit_is_turned_away_unread() {
        let mut played = played(Role::Server);
        // 16385 bytes, in a four-byte length; none of them is sent.
        let stream = played.request(&[0x01, 0x80, 0x00, 0x40, 0x01]);
        assert!(!played.settle());
        assert_eq!(stream.send.stopped(), Some(ErrorCode::H3_EXCESSIVE_LOAD));
        assert_eq!(
            stream.receive.reset_code(),
            Some(ErrorCode::H3_EXCESSIVE_LOAD)
        );
        assert!(!played.driver.request_node_live(id_of(&stream)));
        assert_eq!(played.closed_with(), None);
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
        // A prefix that needs one entry of a dynamic table, which has none.
        let _stream = played.request(&headers_frame(&[0x02, 0x00, 0x80]));
        assert!(played.settle());
        assert_eq!(
            played.end,
            Some(ConnectionEnd::Failed {
                error: ConnectionError::FieldSectionDecompression
            })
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
    fn a_field_section_that_decodes_to_more_than_the_limit_is_excessive_load() {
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
        assert_eq!(stream.send.stopped(), Some(ErrorCode::H3_EXCESSIVE_LOAD));
        assert_eq!(
            stream.receive.reset_code(),
            Some(ErrorCode::H3_EXCESSIVE_LOAD)
        );
        assert_eq!(played.closed_with(), None);
    }
}
