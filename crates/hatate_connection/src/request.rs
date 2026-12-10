//! The node of a request stream a client opened: reading the start of the
//! stream, and then handing the stream over or refusing it.
use frunk_core::coproduct::Coproduct;
use hatate_wire::{
    Role,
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
    codeless::{CodelessReceiveStream, StoppedOnDrop},
    config::ConnectionChoices,
    error::{ConnectionError, FrameOrderError},
    peer::Parts,
    qpack_table::QpackTables,
    quic::{QuicLayer, ReceiveStream, SendStream},
    request_reader::stop_on_drop,
    state::{Closing, DispatchedRequest, Incoming, LocalSide, RequestFrames},
    structure::{Connection, RequestAsk, RequestStart, RequestStream, WakePriority},
};

/// How reading the start of a request stream ended without a stream to hand
/// over.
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

/// Reads the start of the request stream `receive`: the type and the Length
/// of its first frame whose type is not reserved ([RFC 9114 §4.1],
/// [RFC 9114 §7.2.8]).
///
/// The stream ends up at that frame, whose payload is not read, with its
/// receiving end stopping the peer with the code of the server's reader
/// ([`stop_on_drop`]) when it is dropped. A DATA frame is no frame to start
/// a request with: the connection fails with H3_FRAME_UNEXPECTED, as for
/// any invalid sequence of frames ([RFC 9114 §4.1]), and a HEADERS frame
/// is left to the reader of the stream, which is the first to look at it.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §7.2.8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.8
async fn read_stream_start<Y: QuicLayer>(
    receive: Y::ReceiveStream,
) -> Result<RequestFrames<Y>, Refusal> {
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
    match start {
        // The first frame is one that no part has, which wire.md gives up as
        // a request stream: the stream is refused with
        // H3_STREAM_CREATION_ERROR. This is not what RFC 9114 asks: a frame of
        // an unknown type MAY come on a request stream before, after or
        // between the frames of the message, and an endpoint MUST ignore
        // it ([RFC 9114 §4.1], [RFC 9114 §9]). A client that sends one
        // before HEADERS is refused for it, and a retry brings the same
        // frame; reading on to the first known frame needs what wire.md
        // gives up ("this stream is no request stream") undone.
        //
        // [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
        // [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
        ReceivedStream::Unknown(unknown) => {
            drop(unknown.map_io(|mut stream| {
                stream.stop_sending(ErrorCode::H3_STREAM_CREATION_ERROR);
            }));
            Err(Refusal::Stream(ErrorCode::H3_STREAM_CREATION_ERROR))
        }
        ReceivedStream::Known(known) => match known.into_stream() {
            Coproduct::Inl(frames) => {
                let mut frames =
                    frames.map_io(|stream| StoppedOnDrop::new(stream, stop_on_drop(Role::Server)));
                if frames.frame().frame_type()
                    == FrameType::Known(Coproduct::Inl(RequestFrameType::Data))
                {
                    // The connection closes, and with it the stream.
                    frames.into_io().done();
                    return Err(Refusal::Connection(ConnectionError::FrameOrder {
                        source: FrameOrderError::RequestWithoutHeaders,
                    }));
                }
                Ok(frames)
            }
            Coproduct::Inr(none) => match none {},
        },
    }
}

#[export_needs]
impl<T: ConnectionChoices, Q: Composition> CallKind<Q, RequestStream<T>> for ReadRequestStart<T> {
    type Needs = List![
        Mut<Closing>,
        Ref<LocalSide>,
        Mut<Incoming<T::Layer>>,
        Mut<QpackTables<T::EncoderPolicy>>,
        OwnAddress<KeyAddress<Connection<T>, RequestStream<T>>>,
        Requests<NodeRequest<Connection<T>, RequestStream<T>>>
    ];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(start: &mut RequestStart<T::Layer>) -> Self {
        // invariant: the node is started once, with its stream.
        let receive = start.receive.take().expect("the stream is taken once");
        let send = start.send.take().expect("the stream is taken once");
        ReadRequestStart::new(receive, send)
    }
}

/// Reads the start of a bidirectional stream a client opened, and then
/// queues the stream for the application to take over, or refuses it, and
/// asks its node to end ([RFC 9114 §4.1]).
///
/// Only the start is read here: the type and Length of the first frame that
/// is not reserved. The frames themselves, from that frame on, are read by
/// the reader the application takes over, so that a client that is slow to
/// send its first frame holds up no other request, and what is read of the
/// stream here is a few octets. What the reasons to refuse a stream are, and
/// with what: a stream that ends before its first frame is incomplete
/// (H3_REQUEST_INCOMPLETE, [RFC 9114 §4.1]); one that fails or that the peer
/// resets is cancelled (H3_REQUEST_CANCELLED, [RFC 9114 §4.1.1]); a first
/// frame that no part of the connection has is refused with
/// H3_STREAM_CREATION_ERROR. A first frame of a type that no request stream
/// has, one that starts with a DATA frame, or one whose head is cut short,
/// fails the connection. A stream whose
/// first frame is read after a GOAWAY frame that names it was asked for is
/// turned away as well, unprocessed ([RFC 9114 §5.2]).
///
/// A stream refused with an error of the stream, or turned away, is a stream
/// this endpoint stops reading, which the peer's encoder is told of
/// ([RFC 9204 §2.2.2.2], [RFC 9204 §4.4.2]): it may have field sections that
/// refer to the dynamic table, and the stream is no longer read to
/// acknowledge them. One that ended before its first frame is not.
///
/// A first frame that no part has is refused although [RFC 9114 §4.1] and
/// [RFC 9114 §9] have the endpoint ignore such frames: this deviates from
/// them (see `read_stream_start`).
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
/// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
/// [RFC 9204 §2.2.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.2
/// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
#[call]
pub(crate) async fn read_request_start<
    T: ConnectionChoices,
    W: CallFamily<
            C = ReadRequestStart<T>,
            K = RequestStream<T>,
            Q: Composition<Priority = WakePriority>,
        >,
>(
    host: &mut impl LentAccess<Family = W>,
    receive: <T::Layer as QuicLayer>::ReceiveStream,
    mut send: <T::Layer as QuicLayer>::SendStream,
) {
    let id = receive.stream_id();
    let outcome = read_stream_start::<T::Layer>(receive).await;
    host.with(|mut view| {
        let list_pat![closing, local, incoming, tables, own, requests] = view.needs();
        match outcome {
            Ok(frames) => {
                let request = DispatchedRequest { id, frames, send };
                // A GOAWAY frame may have been asked for since the stream
                // was accepted: the request it names are not processed
                // (RFC 9114 §5.2).
                if local.rejects(id) {
                    request.reject();
                    tables.cancel_stream(closing, id);
                } else {
                    incoming.push(request);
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
    use nitori_call::OnReceiver;
    use sakuya_var_int::VarInt;

    use crate::{
        ConnectionDriver, LayerChoices,
        error::{ConnectionEnd, ConnectionError, FrameOrderError, SendGoawayError},
        quic::{BidirectionalStream, SendStream, StreamId},
        test_support::{MemoryBidirectionalStream, MemoryLayer, memory_layers},
    };

    /// A server, whose peer the test plays through the client's layer.
    struct Played {
        driver: ConnectionDriver<LayerChoices<MemoryLayer>>,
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
    fn a_request_stream_whose_first_frame_is_unknown_is_refused_with_a_stream_creation_error() {
        let mut played = played(Role::Server);
        let stream = played.request(&UNKNOWN_FRAME);
        assert!(!played.settle());
        assert_eq!(
            stream.send.stopped(),
            Some(ErrorCode::H3_STREAM_CREATION_ERROR)
        );
        assert_eq!(
            stream.receive.reset_code(),
            Some(ErrorCode::H3_STREAM_CREATION_ERROR)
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
    fn a_frame_that_may_not_start_a_request_stream_fails_the_connection() {
        // A type of HTTP/2, a type only a client receives or one of the
        // control stream: H3_FRAME_UNEXPECTED, as the wire says it.
        for first in [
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
                    })
                ),
                "{:?}",
                played.end
            );
            drop(stream);
        }
    }

    #[test]
    fn a_request_stream_that_starts_with_data_fails_the_connection() {
        let mut played = played(Role::Server);
        // DATA is a frame of a request stream, though not the one a request
        // starts with: an invalid sequence of frames, which fails the
        // connection (RFC 9114 §4.1).
        let stream = played.request(&[0x00, 0x01, b'a']);
        assert!(played.settle());
        assert_eq!(
            played.end,
            Some(ConnectionEnd::Failed {
                error: ConnectionError::FrameOrder {
                    source: FrameOrderError::RequestWithoutHeaders
                }
            })
        );
        assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
        assert!(played.driver.take_request().is_none());
        drop(stream);
    }

    #[test]
    fn a_stream_that_fails_or_is_reset_before_its_first_frame_cancels_the_request() {
        let mut played = played(Role::Server);
        // Before the first byte, and inside the head of the first frame.
        let reset_early = played.request(&[]);
        let mut sending = reset_early.send;
        crate::quic::SendStream::reset(&mut sending, ErrorCode::H3_INTERNAL_ERROR);
        let reset_early = BidirectionalStream {
            receive: reset_early.receive,
            send: sending,
        };
        let failed_late = played.request(&[0x01]);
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
    fn a_stream_that_ends_inside_the_head_of_its_first_frame_fails_the_connection() {
        let mut played = played(Role::Server);
        let stream = played.request(&[0x01]);
        stream.send.end();
        assert!(played.settle());
        assert_eq!(played.closed_with(), Some(ErrorCode::H3_FRAME_ERROR));
    }

    #[test]
    fn a_first_frame_that_arrives_late_holds_up_no_other_request() {
        let mut played = played(Role::Server);
        // The type of a frame, and not its Length.
        let slow = played.request(&[0x01]);
        let quick = played.request(&UNKNOWN_FRAME);
        assert!(!played.settle());
        assert!(played.driver.request_node_live(id_of(&slow)));
        assert_eq!(
            quick.receive.reset_code(),
            Some(ErrorCode::H3_STREAM_CREATION_ERROR)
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
    fn the_nodes_of_requests_that_are_queued_end() {
        let mut played = played(Role::Server);
        let streams: Vec<MemoryBidirectionalStream> =
            (0..8).map(|_| played.request(&headers(10))).collect();
        assert!(!played.settle());
        for (index, stream) in streams.iter().enumerate() {
            assert!(
                !played.driver.request_node_live(id_of(stream)),
                "the node of stream {index} ended"
            );
        }
        let queued = core::iter::from_fn(|| played.driver.take_request()).count();
        assert_eq!(queued, streams.len());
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
            // The streams that are not turned away are queued, and the
            // nodes of all of them are done.
            assert!(!played.driver.request_node_live(id_of(stream)));
        }
        let queued: Vec<_> = core::iter::from_fn(|| played.driver.take_request())
            .map(|request| request.id)
            .collect();
        assert_eq!(queued, [id_of(&streams[0]), id_of(&streams[1])]);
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
        let mut request = played.driver.take_request().expect("the request is queued");
        assert_eq!(request.id, id_of(&stream));
        assert_eq!(
            request.frames.frame().frame_type(),
            FrameType::Known(Coproduct::Inl(RequestFrameType::Headers))
        );
        assert_eq!(stream.receive.reset_code(), None);
    }

    #[test]
    fn a_request_whose_first_frame_is_read_after_the_goaway_frame_is_turned_away() {
        let mut played = played(Role::Server);
        let bytes = headers_frame(&get_payload());
        // The type of the first frame and the first octet of its Length
        // (two octets) are read when the GOAWAY frame is asked for.
        let (first, rest) = bytes.split_at(2);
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
    fn a_goaway_frame_may_not_name_a_request_that_waits_to_be_taken() {
        let mut played = played(Role::Server);
        let payload = get_payload();
        // Streams 0, 4, 8 of the client, whose first frames are read and wait;
        // the application has taken none.
        let streams: Vec<MemoryBidirectionalStream> = (0..3)
            .map(|_| played.request(&headers_frame(&payload)))
            .collect();
        assert!(!played.settle());
        let four = GoawayId::new(VarInt::from_u32(4));
        assert_eq!(
            played.driver.send_goaway(four),
            Err(SendGoawayError::Accepted {
                id: four,
                accepted: id_of(&streams[2]),
            })
        );
        assert!(!played.settle());
        // Nothing was turned away: the streams are still read, and are taken
        // in the order they were queued.
        for stream in &streams {
            assert_eq!(stream.receive.reset_code(), None);
            assert_eq!(stream.send.stopped(), None);
        }
        let queued: Vec<_> = core::iter::from_fn(|| played.driver.take_request())
            .map(|request| request.id)
            .collect();
        assert_eq!(
            queued,
            [id_of(&streams[0]), id_of(&streams[1]), id_of(&streams[2])]
        );
        // The next stream may be named.
        played
            .driver
            .send_goaway(GoawayId::new(VarInt::from_u32(12)))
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
    fn a_request_is_queued_at_its_first_frame_with_the_frames_after_it() {
        let mut played = played(Role::Server);
        let payload = get_payload();
        let mut bytes = headers_frame(&payload);
        // A DATA frame of one byte follows, and the end of the stream.
        bytes.extend([0x00, 0x01, b'x']);
        let stream = played.request(&bytes);
        stream.send.end();
        assert!(!played.settle());
        assert!(!played.driver.request_node_live(id_of(&stream)));
        let mut request = played.driver.take_request().expect("the request is queued");
        assert_eq!(request.id, id_of(&stream));
        assert!(played.driver.take_request().is_none());
        // Neither end of the stream was touched, and the frames are at the
        // HEADERS frame, whose payload is not read.
        assert_eq!(stream.receive.reset_code(), None);
        assert_eq!(stream.send.stopped(), None);
        let frame = request.frames.frame();
        assert_eq!(
            frame.frame_type(),
            FrameType::Known(Coproduct::Inl(RequestFrameType::Headers))
        );
        assert_eq!(
            frame.length().get().get(),
            u64::try_from(payload.len()).unwrap()
        );
        // The next frame is the DATA frame after it.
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
    fn requests_are_queued_in_the_order_their_first_frames_were_read() {
        let mut played = played(Role::Server);
        let payload = get_payload();
        let length = u8::try_from(payload.len()).unwrap();
        // The first has the type of its frame, and its Length is yet to come.
        let first = played.request(&[0x01]);
        let second = played.request(&headers_frame(&payload));
        let third = played.request(&headers_frame(&payload));
        assert!(!played.settle());
        first.send.write(&[length]);
        assert!(!played.settle());
        let ids: Vec<_> = core::iter::from_fn(|| played.driver.take_request())
            .map(|request| request.id)
            .collect();
        assert_eq!(ids, [id_of(&second), id_of(&third), id_of(&first)]);
    }
}
