//! Reading the first signal and completing the owning part's header.
use crate::{
    ConnectionComposition,
    codeless::{CodelessReceiveStream, StoppedOnDrop},
    error::{ConnectionError, FrameOrderError},
    protocol::streams::{Arrival, Interrupted, RequestType, SplitHttp, Tail, Wires},
    quic::{Metadata, QuicLayer},
    request_reader::stop_on_drop,
    state::{DispatchedFrames, Layer, PositionOf},
};
use hatate_wire::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{FrameType, RequestFrameType},
    stream::{
        ReceivedStream,
        class::{ClientInitiatedBidirectional, ServerInitiatedBidirectional},
        codec::{ReadBidirectionalStreamError, ReceivedBidirectionalStream},
        part::StreamSet,
    },
};
use nitori_call::OnReceiver;
use nitori_codec::{DecodeFrom, staged::MapIo};

/// How reading the start of a request stream ended without a stream to hand
/// over.
pub(super) enum Refusal<T: ConnectionComposition> {
    /// A failure of the stream: the stream is abandoned with the code, and
    /// the connection goes on.
    Stream(ErrorCode),
    InterruptedClient(Interrupted<T, ClientInitiatedBidirectional>),
    InterruptedServer(Interrupted<T, ServerInitiatedBidirectional>),
    NoServerSignal,
    /// A failure of the connection.
    Connection(ConnectionError),
}

impl<T: ConnectionComposition> Refusal<T> {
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

#[expect(
    clippy::large_enum_variant,
    reason = "the caller dispatches the result immediately, boxing would allocate per HTTP request"
)]
pub(super) enum Start<T: ConnectionComposition> {
    Request(DispatchedFrames<T>),
    Client(Arrival<T, ClientInitiatedBidirectional>),
    Server(Arrival<T, ServerInitiatedBidirectional>),
}

/// Classify a client-initiated stream. A request starts with the type and
/// length of its first non-reserved frame ([RFC 9114 §4.1], [RFC 9114 §7.2.8]).
/// An extension reads its own header, which need not contain a frame length.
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
pub(super) async fn read_stream_start<T: ConnectionComposition>(
    receive: <Layer<T> as QuicLayer>::ReceiveStream,
) -> Result<Start<T>, Refusal<T>> {
    type Stream<T> = CodelessReceiveStream<<Layer<T> as QuicLayer>::ReceiveStream, PositionOf<T>>;
    let start = <ReceivedBidirectionalStream<
        Wires<T>,
        ClientInitiatedBidirectional,
        Stream<T>,
        Metadata<Layer<T>>,
    > as DecodeFrom<Stream<T>, OnReceiver>>::decode_from(
        CodelessReceiveStream::new(receive)
    )
    .await;
    let start = match start {
        Ok(start) => start,
        // The request is incomplete: nothing of it arrived.
        Err(ReadBidirectionalStreamError::EndedBeforeType) => {
            return Err(Refusal::Stream(ErrorCode::H3_REQUEST_INCOMPLETE));
        }
        Err(ReadBidirectionalStreamError::Part { source }) => {
            let result = <Wires<T> as SplitHttp<ClientInitiatedBidirectional>>::split_error::<
                crate::error::StreamReadError<crate::quic::ReceiveError<Layer<T>>>,
            >(source.into_inner());
            return Err(match result {
                Ok(error) => Refusal::of_read_failure(error.error_code()),
                Err(error) => match error.error_code() {
                    Some(code) => Refusal::Connection(ConnectionError::StreamStart { code }),
                    None => Refusal::InterruptedClient(error),
                },
            });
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
        ReceivedStream::Known(known) => match <Wires<T> as SplitHttp<
            ClientInitiatedBidirectional,
        >>::split::<Stream<T>, Metadata<Layer<T>>>(
            known.into_stream()
        ) {
            Ok(frames) => {
                let mut frames =
                    frames.map_io(|stream| StoppedOnDrop::new(stream, stop_on_drop(Role::Server)));
                if let FrameType::Known(value) = frames.frame_ref().frame_type()
                    && value.into_http() == RequestFrameType::Data
                {
                    // The connection closes, and with it the stream.
                    frames.into_io().done();
                    return Err(Refusal::Connection(ConnectionError::FrameOrder {
                        source: FrameOrderError::RequestWithoutHeaders,
                    }));
                }
                Ok(Start::Request(frames))
            }
            Err(extension) => Ok(Start::Client(<Tail<T> as StreamSet<
                ClientInitiatedBidirectional,
                Wires<T>,
            >>::map_stream_io::<
                Stream<T>,
                _,
                Metadata<Layer<T>>,
            >(
                extension,
                CodelessReceiveStream::into_inner,
            ))),
        },
    }
}

/// Only stream extensions can claim a server-initiated stream.
pub(super) async fn read_server_start<T: ConnectionComposition>(
    receive: <Layer<T> as QuicLayer>::ReceiveStream,
) -> Result<Start<T>, Refusal<T>> {
    type Stream<T> = CodelessReceiveStream<<Layer<T> as QuicLayer>::ReceiveStream>;
    let start = <ReceivedBidirectionalStream<
        Wires<T>,
        ServerInitiatedBidirectional,
        Stream<T>,
        Metadata<Layer<T>>,
    > as DecodeFrom<Stream<T>, OnReceiver>>::decode_from(
        CodelessReceiveStream::new(receive)
    )
    .await;
    match start {
        Ok(ReceivedStream::Known(known)) => match <Wires<T> as SplitHttp<
            ServerInitiatedBidirectional,
        >>::split::<Stream<T>, Metadata<Layer<T>>>(
            known.into_stream()
        ) {
            Ok(none) => match none {},
            Err(stream) => Ok(Start::Server(<Tail<T> as StreamSet<
                ServerInitiatedBidirectional,
                Wires<T>,
            >>::map_stream_io::<
                Stream<T>,
                _,
                Metadata<Layer<T>>,
            >(
                stream, CodelessReceiveStream::into_inner
            ))),
        },
        Ok(ReceivedStream::Unknown(_)) | Err(ReadBidirectionalStreamError::EndedBeforeType) => Err(
            Refusal::Connection(ConnectionError::ServerBidirectionalStream),
        ),
        Err(ReadBidirectionalStreamError::Part { source }) => {
            let error = match <Wires<T> as SplitHttp<ServerInitiatedBidirectional>>::split_error::<
                crate::error::StreamReadError<crate::quic::ReceiveError<Layer<T>>>,
            >(source.into_inner())
            {
                Ok(never) => match never {},
                Err(error) => error,
            };
            Err(match error.error_code() {
                Some(code) => Refusal::Connection(ConnectionError::StreamStart { code }),
                None => Refusal::InterruptedServer(error),
            })
        }
        Err(e) => match e.error_code() {
            Some(ErrorCode::H3_STREAM_CREATION_ERROR) => Err(Refusal::Connection(
                ConnectionError::ServerBidirectionalStream,
            )),
            Some(code) => Err(Refusal::Connection(ConnectionError::StreamStart { code })),
            None => Err(Refusal::NoServerSignal),
        },
    }
}
