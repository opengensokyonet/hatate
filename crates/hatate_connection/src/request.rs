//! The node of a peer-initiated bidirectional stream. Classify it, then
//! queue an HTTP request, hand off an extension stream, or refuse it.
mod start;
#[cfg(test)]
mod unknown_first_frame_tests;

use crate::protocol::streams::{Dispatch, Extensions, NotRequest, Wires};
use hatate_wire::{
    Role,
    error_code::ErrorCode,
    stream::class::{ClientInitiatedBidirectional, ServerInitiatedBidirectional},
};
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanNeeds},
    export_needs,
    need::{Fire, Mut, OwnAddress, Ref, Requests, SequentialNeeds},
    nitori_hetero::{List, list_pat},
    request::NodeRequest,
    structure::KeyAddress,
};
use start::{Refusal, Start, read_server_start, read_stream_start};

use crate::{
    ConnectionComposition, LayerOf, ReservedValuePolicyOf,
    qpack_table::QpackTablesOf,
    quic::{QuicLayer, ResetStream, StreamIdentity},
    request_stream::stop_on_drop,
    reserved_values::ReservedValues,
    state::{Closing, DispatchedRequest, Incoming, Layer, LocalSide},
    structure::{Connection, FinishStart, RequestStart, RequestStream, WakePriority},
};

#[export_needs(export)]
impl<T: ConnectionComposition, Q: Composition> CallKind<Q, RequestStream<T>>
    for ReadRequestStart<T>
{
    type Needs = SequentialNeeds<
        List![
            List![
                Mut<Closing>,
                Ref<LocalSide>,
                Mut<Incoming<T>>,
                Mut<QpackTablesOf<T::Choices>>,
                OwnAddress<KeyAddress<Connection<T>, RequestStream<T>>>,
                Requests<NodeRequest<Connection<T>, RequestStream<T>>>,
                Mut<ReservedValues<ReservedValuePolicyOf<T::Choices>>>
            ],
            Fire<NotRequest>
        ],
    >;
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(start: &mut RequestStart<LayerOf<T::Choices>>) -> Self {
        // invariant: the node is started once, with its stream.
        let receive = start.receive.take().expect("the stream is taken once");
        let send = start.send.take().expect("the stream is taken once");
        ReadRequestStart::new(receive, send, start.role)
    }
}

/// Reads the start of one bidirectional stream. Hand a recognized extension
/// stream to its owner as this node ends. For a request, queue the stream
/// for the application or refuse it ([RFC 9114 §4.1]).
///
/// Reserved frames ([RFC 9114 §7.2.8]) and unknown extension frames
/// ([RFC 9114 §4.1], [RFC 9114 §9]) before the first recognized frame on a
/// client-initiated stream are skipped streamingly with constant memory. An
/// HTTP request is read only through the type and Length of that first
/// recognized frame. The frames themselves, from that frame on, are read by
/// the reader the application takes over, so that a client that is slow to
/// send its first frame holds up no other request, and what is read of the
/// stream here is a few octets. What the reasons to refuse a stream are, and
/// with what: a stream that ends at a frame boundary before any recognized
/// frame (including after reserved or unknown frames) is incomplete
/// (H3_REQUEST_INCOMPLETE, [RFC 9114 §4.1]); one that fails or that the peer
/// resets is cancelled (H3_REQUEST_CANCELLED, [RFC 9114 §4.1.1]). A first
/// recognized frame of a type that no request stream has, one that starts with
/// a DATA frame, or a frame whose head or skipped payload is cut short, fails
/// the connection. A stream whose first recognized frame is read after a
/// GOAWAY frame that names it was asked for is turned away as well,
/// unprocessed ([RFC 9114 §5.2]).
///
/// A stream refused with an error of the stream, or turned away, is a stream
/// this endpoint stops reading, which the peer's encoder is told of
/// ([RFC 9204 §2.2.2.2], [RFC 9204 §4.4.2]): it may have field sections that
/// refer to the dynamic table, and the stream is no longer read to
/// acknowledge them. One that ended before its first recognized frame is not.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
/// [RFC 9114 §7.2.8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.8
/// [RFC 9114 §9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-9
/// [RFC 9204 §2.2.2.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.2.2
/// [RFC 9204 §4.4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.2
#[call]
pub async fn read_request_start<
    T: ConnectionComposition,
    W: CallFamily<
            C = ReadRequestStart<T>,
            K = RequestStream<T>,
            Q: Composition<Priority = WakePriority>,
        >,
>(
    host: &mut impl LentAccess<Family = W>,
    receive: <LayerOf<T::Choices> as QuicLayer>::ReceiveStream,
    mut send: <LayerOf<T::Choices> as QuicLayer>::SendStream,
    role: Role,
) {
    let id = receive.stream_id();
    let outcome = match role {
        Role::Server => {
            let reserved = host.with(|mut view| {
                let (reserved, _) = view
                    .needs()
                    .reborrow()
                    .next(|list_pat![_, _, _, _, _, _, reserved]| reserved.no_error_code());
                reserved
            });
            let on_drop = reserved.map_or(stop_on_drop(role), Into::into);
            read_stream_start::<T>(receive, on_drop).await
        }
        Role::Client => read_server_start::<T>(receive).await,
    };
    host.with(|mut view| {
        let (retired, rest) = view.needs().reborrow().next(
            |list_pat![closing, local, incoming, tables, own, requests, _]| {
                let mut retired = role == Role::Server;
                let mut end = FinishStart::End;
                match outcome {
                    Ok(Start::Server(stream)) => {
                        end = FinishStart::Deliver(<Extensions<T> as Dispatch<
                            Layer<T>,
                            ServerInitiatedBidirectional,
                            Wires<T>,
                        >>::deliver(
                            stream, send
                        ));
                    }
                    Ok(Start::Client(stream)) => {
                        end = FinishStart::Deliver(<Extensions<T> as Dispatch<
                            Layer<T>,
                            ClientInitiatedBidirectional,
                            Wires<T>,
                        >>::deliver(
                            stream, send
                        ));
                    }
                    Err(Refusal::NoServerSignal) => send.reset(ErrorCode::H3_REQUEST_CANCELLED),
                    Err(Refusal::InterruptedClient(error)) => {
                        <Extensions<T> as Dispatch<
                            Layer<T>,
                            ClientInitiatedBidirectional,
                            Wires<T>,
                        >>::interrupted(error, send)
                    }
                    Err(Refusal::InterruptedServer(error)) => {
                        <Extensions<T> as Dispatch<
                            Layer<T>,
                            ServerInitiatedBidirectional,
                            Wires<T>,
                        >>::interrupted(error, send)
                    }
                    Ok(Start::Request(frames)) => {
                        let request = DispatchedRequest::<T> { id, frames, send };
                        // A GOAWAY frame may have been asked for since the stream
                        // was accepted: the request it names are not processed
                        // (RFC 9114 §5.2).
                        if local.rejects(id) {
                            request.reject();
                            tables.cancel_stream(closing, id);
                        } else {
                            retired = false;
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
                requests.push(NodeRequest::new(own.clone(), end));
                if retired {
                    incoming.retire(id);
                }
                retired
            },
        );
        if retired {
            rest.next(|mut fire| fire.fire(id));
        }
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

    use hatate_wire::{
        Role,
        error_code::ErrorCode,
        frame::{FrameType, GoawayId, RequestFrameType},
    };
    use nitori_call::OnReceiver;
    use nitori_driver::nitori_hetero::sum::Sum1;
    use sakuya_var_int::VarInt;

    use crate::{
        ConnectionCore, LayerChoices,
        error::{ConnectionEnd, ConnectionError, FrameOrderError, SendGoawayError},
        quic::{BidirectionalStream, StreamId, StreamIdentity},
        test_support::{MemoryBidirectionalStream, MemoryLayer, memory_layers},
    };

    /// A server, whose peer the test plays through the client's layer.
    pub(super) struct Played {
        pub(super) driver: crate::test_support::Driven<LayerChoices<MemoryLayer>>,
        pub(super) end: Option<ConnectionEnd>,
        /// The layer of the server, to see how it closed.
        observer: MemoryLayer,
        client: MemoryLayer,
    }

    pub(super) fn played(role: Role) -> Played {
        let (client, server) = memory_layers();
        let (own, peer) = match role {
            Role::Client => (client, server),
            Role::Server => (server, client),
        };
        Played {
            driver: crate::test_support::Driven::new(ConnectionCore::new(own.clone(), role)),
            end: None,
            observer: own,
            client: peer,
        }
    }

    impl Played {
        /// Polls until nothing changes; whether the connection ended.
        pub(super) fn settle(&mut self) -> bool {
            for _ in 0..30 {
                if self.end.is_some() {
                    break;
                }
                let polled = Pin::new(&mut *self.driver.driver())
                    .poll(&mut Context::from_waker(Waker::noop()));
                if let Poll::Ready(end) = polled {
                    self.end = Some(end);
                }
            }
            self.end.is_some()
        }

        /// The code the connection closed its layer with, if it did.
        pub(super) fn closed_with(&self) -> Option<ErrorCode> {
            self.observer.closed().map(|(by_this_end, code)| {
                assert!(by_this_end, "the connection closed it, not the peer");
                code
            })
        }

        /// Opens a request stream as the peer, with `bytes` written to it.
        pub(super) fn request(&self, bytes: &[u8]) -> MemoryBidirectionalStream {
            let stream = self.client.open_bidirectional();
            stream.send.write(bytes);
            stream
        }
    }

    pub(super) fn id_of(stream: &MemoryBidirectionalStream) -> StreamId {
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
    pub(super) fn get_payload() -> Vec<u8> {
        let mut payload = vec![0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x0b];
        payload.extend(b"example.com");
        payload
    }

    pub(super) fn headers_frame(payload: &[u8]) -> Vec<u8> {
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
    pub(super) const UNKNOWN_FRAME: [u8; 3] = [0x2a, 0x01, b'a'];
    // WebTransport's bidirectional signal (0x41) is an unknown frame when
    // WebTransport is not selected in the connection's parts.
    pub(super) const UNKNOWN_WT_SIGNAL_FRAME: [u8; 4] = [0x40, 0x41, 0x01, b'a'];

    #[test]
    fn a_request_stream_that_ends_before_its_first_frame_is_incomplete() {
        let mut played = played(Role::Server);
        let empty = played.request(&[]);
        empty.send.end();
        // Reserved and unknown frames before it do not count as a first frame.
        let reserved = played.request(&[0x21, 0x01, b'a']);
        reserved.send.end();
        let unknown = played.request(&UNKNOWN_FRAME);
        unknown.send.end();
        let wt_signal = played.request(&UNKNOWN_WT_SIGNAL_FRAME);
        wt_signal.send.end();
        assert!(!played.settle());
        for stream in [&empty, &reserved, &unknown, &wt_signal] {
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
        crate::quic::ResetStream::reset(&mut sending, ErrorCode::H3_INTERNAL_ERROR);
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
        // The type of a frame, and not its Length; and an unknown frame whose
        // payload has not finished arriving.
        let slow = played.request(&[0x01]);
        let slow_unknown = played.request(&[0x2a, 0x02, b'a']);
        let quick = played.request(&UNKNOWN_FRAME);
        quick.send.end();
        assert!(!played.settle());
        assert!(played.driver.request_node_live(id_of(&slow)));
        assert!(played.driver.request_node_live(id_of(&slow_unknown)));
        assert_eq!(
            quick.receive.reset_code(),
            Some(ErrorCode::H3_REQUEST_INCOMPLETE)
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
            }
            stream.send.end();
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
            FrameType::Known(Sum1::V0(RequestFrameType::Headers))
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
            FrameType::Known(Sum1::V0(RequestFrameType::Headers))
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
            FrameType::Known(Sum1::V0(RequestFrameType::Data))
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
