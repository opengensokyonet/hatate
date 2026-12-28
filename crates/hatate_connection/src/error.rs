//! How a connection ends, and the failures that end it or that a request of
//! the application meets.
use alloc::sync::Arc;
use core::fmt;

use hatate_wire::{
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{GoawayId, PushId},
};
use hatate_wire_qpack::QpackErrorCode;
use sakuya_var_int::VarInt;
use snafu::Snafu;

pub use crate::{
    head::MalformedMessageError,
    qpack_table::{DecoderInstructionError, EncoderInstructionError},
};
use crate::{
    protocol::StreamSide,
    quic::{LayerEnd, StreamId},
};

/// A critical stream, of which each endpoint opens one and the peer opens at
/// most one ([RFC 9114 §6.2.1], [RFC 9204 §4.2]).
///
/// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
/// [RFC 9204 §4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SingleStreamKind {
    /// The control stream.
    Control,
    /// The QPACK encoder stream.
    QpackEncoder,
    /// The QPACK decoder stream.
    QpackDecoder,
}

/// The QUIC layer handed over a bidirectional stream with another holder
/// of at least one local end. HTTP/3 requests a stop and a reset with
/// H3_INTERNAL_ERROR and releases both ends without using the stream.
/// Other streams on the connection can still be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the QUIC layer shared the {side:?} end of bidirectional stream {stream:?}"))]
pub struct SharedBidirectionalStreamError {
    /// The stream that HTTP/3 could not take over.
    pub stream: StreamId,
    /// The shared direction, or [`StreamSide::Receive`] when both were shared.
    pub side: StreamSide,
}

/// Why a connection ends with an error ([RFC 9114 §8]): the code it is
/// closed with is [`code`](Self::code).
///
/// The code of a failure of a stream is the one `hatate_wire` and
/// `hatate_wire_qpack` give it; the source of such a failure is not kept,
/// because the connection ends in the call that read it.
///
/// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum ConnectionError {
    /// The local QUIC layer handed over a unidirectional stream with
    /// another holder. The connection cannot read its type or write the
    /// start of a locally opened stream exclusively.
    #[snafu(display("the QUIC layer shared the {side:?} end of unidirectional stream {stream:?}"))]
    SharedStream {
        /// The stream the layer opened or accepted.
        stream: StreamId,
        /// The local direction that was shared.
        side: StreamSide,
    },
    /// The start of a unidirectional stream of the peer is not valid.
    #[snafu(display("a unidirectional stream of the peer does not start validly ({code})"))]
    StreamStart {
        /// The code of the failure.
        code: ErrorCode,
    },
    /// The peer opened a second stream of a kind it opens once
    /// ([RFC 9114 §6.2.1]).
    ///
    /// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
    #[snafu(display("the peer opened a second {kind:?} stream"))]
    DuplicateStream {
        /// The kind of stream.
        kind: SingleStreamKind,
    },
    /// The peer opened a push stream, promised a push or cancelled one,
    /// although this endpoint sent no MAX_PUSH_ID and allows no push
    /// ([RFC 9114 §4.6], [RFC 9114 §7.2.3], [RFC 9114 §7.2.5]).
    ///
    /// [RFC 9114 §4.6]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.6
    /// [RFC 9114 §7.2.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.3
    /// [RFC 9114 §7.2.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.5
    #[snafu(display("the peer used a push, and no push is allowed"))]
    PushNotAllowed,
    /// A critical stream this endpoint opened could not be opened or
    /// written: the peer stopped it, or the transport failed it
    /// ([RFC 9114 §6.2.1], [RFC 9204 §4.2]).
    ///
    /// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
    /// [RFC 9204 §4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
    #[snafu(display("the {kind:?} stream of this endpoint is closed"))]
    LocalStreamClosed {
        /// The kind of stream.
        kind: SingleStreamKind,
    },
    /// The control stream of the peer failed, or a frame on it is not
    /// valid.
    #[snafu(display("the control stream of the peer failed ({code})"))]
    ControlStream {
        /// The code of the failure.
        code: ErrorCode,
    },
    /// A GOAWAY frame has a larger identifier than an earlier one
    /// ([RFC 9114 §5.2]).
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    #[snafu(display("a GOAWAY frame raises the identifier"))]
    GoawayIncreased {
        /// The identifier of the earlier frame.
        previous: GoawayId,
        /// The identifier of the later one.
        received: GoawayId,
    },
    /// A GOAWAY frame of a server names a stream that is not a
    /// client-initiated bidirectional one ([RFC 9114 §5.2]).
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    #[snafu(display("a GOAWAY frame names a stream that no client opens a request on"))]
    GoawayNotRequestStream {
        /// The identifier of the frame.
        id: GoawayId,
    },
    /// A MAX_PUSH_ID frame has a smaller identifier than an earlier one
    /// ([RFC 9114 §7.2.7]).
    ///
    /// [RFC 9114 §7.2.7]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.7
    #[snafu(display("a MAX_PUSH_ID frame lowers the identifier"))]
    MaxPushIdDecreased {
        /// The identifier of the earlier frame.
        previous: PushId,
        /// The identifier of the later one.
        received: PushId,
    },
    /// The peer, a server, opened a bidirectional stream, which HTTP/3 does
    /// not use ([RFC 9114 §6.1]).
    ///
    /// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
    #[snafu(display("the peer, a server, opened a bidirectional stream"))]
    ServerBidirectionalStream,
    /// A request stream of the peer carries a frame that is not valid there,
    /// or one cut short, in either direction of the stream: the request
    /// frames a server reads, the response frames a client reads
    /// ([RFC 9114 §7.1]).
    ///
    /// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
    #[snafu(display("a request stream of the peer carries an invalid frame ({code})"))]
    RequestStream {
        /// The code of the failure.
        code: ErrorCode,
    },
    /// A frame of a request stream of the peer comes where the order of the
    /// frames of a message does not allow it ([RFC 9114 §4.1],
    /// [RFC 9114 §4.4]).
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    #[snafu(display("a frame of a request stream of the peer comes out of order"))]
    FrameOrder {
        /// The rule of the order that the peer broke.
        source: FrameOrderError,
    },
    /// The field section of a message, a head or trailers, does not decode
    /// with the QPACK state of this endpoint ([RFC 9204 §2.2.3],
    /// [RFC 9204 §4.5.1], [RFC 9204 §4.5.2]).
    ///
    /// [RFC 9204 §2.2.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.3
    /// [RFC 9204 §4.5.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5.1
    /// [RFC 9204 §4.5.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5.2
    #[snafu(display("a field section of the peer cannot be decompressed"))]
    FieldSectionDecompression {
        /// Why it cannot.
        source: FieldSectionDecompressionError,
    },
    /// More streams are blocked on the dynamic table, each with a field
    /// section that waits for entries the peer's encoder has not sent, than
    /// SETTINGS_QPACK_BLOCKED_STREAMS allows ([RFC 9204 §2.1.2]).
    ///
    /// [RFC 9204 §2.1.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2
    #[snafu(display("more than {maximum} streams are blocked on the QPACK dynamic table"))]
    TooManyBlockedStreams {
        /// The number of blocked streams the setting allows.
        maximum: usize,
    },
    /// The QPACK encoder stream of the peer failed.
    #[snafu(display("the QPACK encoder stream of the peer failed ({code})"))]
    QpackEncoderStream {
        /// The code of the failure.
        code: ErrorCode,
    },
    /// An instruction on the QPACK encoder stream does not fit the dynamic
    /// table ([RFC 9204 §4.3]).
    ///
    /// [RFC 9204 §4.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.3
    #[snafu(display("the QPACK encoder stream carries an instruction the table cannot take"))]
    QpackEncoderInstruction {
        /// Why the table cannot take it.
        source: EncoderInstructionError,
    },
    /// The instructions of this endpoint's decoder pile up unwritten on the
    /// QPACK decoder stream ([RFC 9204 §4.4]): a write to it is held up, the
    /// peer not giving the stream room, while the peer goes on opening
    /// streams, which this endpoint takes as too much load
    /// ([RFC 9114 §8.1]).
    ///
    /// [RFC 9114 §8.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8.1
    /// [RFC 9204 §4.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
    #[snafu(display("more than {limit} instructions of the QPACK decoder wait to be written"))]
    QpackDecoderBacklog {
        /// The most instructions that may wait while a write is held up.
        limit: usize,
    },
    /// The QPACK decoder stream of the peer failed.
    #[snafu(display("the QPACK decoder stream of the peer failed ({code})"))]
    QpackDecoderStream {
        /// The code of the failure.
        code: ErrorCode,
    },
    /// An instruction on the QPACK decoder stream refers to what this
    /// endpoint's encoder never sent ([RFC 9204 §4.4]).
    ///
    /// [RFC 9204 §4.4]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4
    #[snafu(display("the QPACK decoder stream carries an instruction the encoder cannot take"))]
    QpackDecoderInstruction {
        /// Why the encoder cannot take it.
        source: DecoderInstructionError,
    },
    /// An HTTP/3 datagram of the peer is malformed: it is too short for its
    /// Quarter Stream ID, or the Quarter Stream ID exceeds 2^60 − 1
    /// ([RFC 9297 §2.1]). The connection reads datagrams only when its
    /// composition has the datagram part.
    ///
    /// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
    #[snafu(display("an HTTP/3 datagram is malformed"))]
    Datagram {
        /// Why it is.
        source: hatate_wire_datagram::ReadDatagramError,
    },
    /// A well-formed HTTP Datagram names a stream the client cannot open
    /// ([RFC 9297 §2.1]).
    ///
    /// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
    #[snafu(display(
        "datagram Quarter Stream ID {} is outside the stream limit {limit}",
        quarter_stream_id.get()
    ))]
    DatagramStreamOutOfRange {
        /// The zero-based ordinal of the client-initiated bidirectional stream.
        quarter_stream_id: hatate_wire_datagram::QuarterStreamId,
        /// The number of such streams the server permits.
        limit: VarInt,
    },
}

impl ConnectionError {
    /// The code the connection is closed with.
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::SharedStream { .. } => ErrorCode::H3_INTERNAL_ERROR,
            Self::StreamStart { code }
            | Self::ControlStream { code }
            | Self::QpackEncoderStream { code }
            | Self::QpackDecoderStream { code }
            | Self::RequestStream { code } => *code,
            Self::ServerBidirectionalStream => ErrorCode::H3_STREAM_CREATION_ERROR,
            Self::FrameOrder { .. } => ErrorCode::H3_FRAME_UNEXPECTED,
            Self::FieldSectionDecompression { .. } | Self::TooManyBlockedStreams { .. } => {
                QpackErrorCode::DecompressionFailed.into()
            }
            Self::DuplicateStream { .. } => ErrorCode::H3_STREAM_CREATION_ERROR,
            Self::LocalStreamClosed { .. } => ErrorCode::H3_CLOSED_CRITICAL_STREAM,
            Self::PushNotAllowed
            | Self::DatagramStreamOutOfRange { .. }
            | Self::GoawayNotRequestStream { .. }
            | Self::GoawayIncreased { .. }
            | Self::MaxPushIdDecreased { .. } => ErrorCode::H3_ID_ERROR,
            Self::QpackEncoderInstruction { .. } => QpackErrorCode::EncoderStreamError.into(),
            Self::QpackDecoderInstruction { .. } => QpackErrorCode::DecoderStreamError.into(),
            Self::QpackDecoderBacklog { .. } => ErrorCode::H3_EXCESSIVE_LOAD,
            // The code of every malformed datagram ([RFC 9297 §2.1]), which
            // the source gives as well.
            //
            // [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
            Self::Datagram { .. } => hatate_wire_datagram::H3_DATAGRAM_ERROR,
        }
    }
}

/// A frame comes where the order of the frames of a message does not allow
/// it ([RFC 9114 §4.1], [RFC 9114 §4.4]): the connection fails with
/// H3_FRAME_UNEXPECTED. The rules are those of the RFC, a closed set.
///
/// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
/// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum FrameOrderError {
    /// The first frame of a request stream is not HEADERS ([RFC 9114
    /// §4.1]).
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    #[snafu(display("a request stream of the peer does not start with a HEADERS frame"))]
    RequestWithoutHeaders,
    /// A response stream of the peer does not carry a HEADERS frame where
    /// one is due: the first frame, or the one after an informational
    /// response, is another frame ([RFC 9114 §4.1]).
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    #[snafu(display("a response stream of the peer has a frame where HEADERS is due"))]
    ResponseWithoutHeaders,
    /// A DATA or HEADERS frame follows the trailers of a message
    /// ([RFC 9114 §4.1]).
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    #[snafu(display("a DATA or HEADERS frame follows the trailers of a message"))]
    FrameAfterTrailers,
    /// A known frame other than DATA, such as HEADERS or PUSH_PROMISE, comes on
    /// a stream that carries a CONNECT tunnel, after the head: once the method
    /// has completed, only DATA frames are permitted ([RFC 9114 §4.4]).
    ///
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    #[snafu(display("a known frame other than DATA comes in a CONNECT tunnel"))]
    FrameInTunnel,
}

/// How a connection ended, which is what a [`ConnectionDriver`] completes
/// with ([RFC 9114 §8]).
///
/// [`ConnectionDriver`]: crate::ConnectionDriver
/// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectionEnd {
    /// The layer ended before this endpoint closed it, and the connection
    /// with it: the application tells a rejection of 0-RTT data, after which
    /// the connection goes on with a new layer, from a close.
    LayerEnded {
        /// How the layer ended.
        end: LayerEnd,
    },
    /// The connection failed, and this endpoint closed the layer with the
    /// code of the failure.
    Failed {
        /// Why it failed.
        error: ConnectionError,
    },
    /// The application of this endpoint closed the connection
    /// ([`ConnectionHandle::close`]), and this endpoint closed the layer with
    /// the code it gave ([RFC 9114 §5.2], [RFC 9114 §8]).
    ///
    /// [`ConnectionHandle::close`]: crate::ConnectionHandle::close
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    /// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
    Closed {
        /// The code the application closed it with.
        code: ErrorCode,
    },
    /// The [`SharedConnectionDriver`] was dropped before the connection
    /// ended: nothing drives the connection any more, so it closed the layer
    /// with H3_INTERNAL_ERROR ([RFC 9114 §8]) and what waits for it fails
    /// with this.
    ///
    /// [`SharedConnectionDriver`]: crate::SharedConnectionDriver
    /// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
    DriverDropped,
    /// An earlier poll of the driver or operation on a handle panicked: the
    /// live connection tree was dropped, and what waits on the connection
    /// ends with this.
    Panicked,
}

/// The connection has ended: what an operation of the application asked of
/// it cannot be done. It is the one definition of this failure; the errors of
/// the operations wrap it as their source.
///
/// Its text says how the connection ended, with the code and the reason
/// phrase when the QUIC connection was closed with them; how a phrase of the
/// peer is shown is told at [`ConnectionClose`]. When the connection failed at
/// this endpoint, the failure is the source.
///
/// [`ConnectionClose`]: crate::quic::ConnectionClose
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionEndedError {
    /// How it ended.
    pub end: ConnectionEnd,
}

impl fmt::Display for ConnectionEndedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the connection ended: ")?;
        match &self.end {
            ConnectionEnd::LayerEnded { end } => end.fmt(f),
            // the failure is the source, which is shown on its own
            ConnectionEnd::Failed { .. } => f.write_str("it failed at this endpoint"),
            ConnectionEnd::Closed { code } => {
                write!(f, "the application of this endpoint closed it with {code}")
            }
            ConnectionEnd::DriverDropped => f.write_str("its driver was dropped"),
            ConnectionEnd::Panicked => {
                f.write_str("its driver, or an operation on a handle, panicked")
            }
        }
    }
}

// Written by hand: SNAFU gives a type a source or none, and here the end
// decides.
impl core::error::Error for ConnectionEndedError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match &self.end {
            ConnectionEnd::Failed { error } => Some(error),
            ConnectionEnd::LayerEnded { .. }
            | ConnectionEnd::Closed { .. }
            | ConnectionEnd::DriverDropped
            | ConnectionEnd::Panicked => None,
        }
    }
}

/// The sending end of a stream cannot be written any more: the peer stopped
/// it ([RFC 9000 §3.5]), or the transport failed it, and the connection has
/// not ended. It is the one definition of this failure; the errors of the
/// operations that write wrap it as their source.
///
/// `E` is the failure of the layer's sending end ([`SendError`]), which is
/// the source: the code of the peer's STOP_SENDING is in it. The failure of a
/// stream is not a failure of the connection, so it has no code of its own
/// ([`ErrorCodeOf`]).
///
/// [`SendError`]: crate::quic::SendError
/// [RFC 9000 §3.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.5
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the stream cannot be written any more"))]
pub struct StreamWriteError<E> {
    /// The failure of the layer's sending end.
    pub source: E,
}

impl<E> ErrorCodeOf<ErrorCode> for StreamWriteError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        None
    }
}

/// The receiving end of a stream failed: the peer reset the stream
/// ([RFC 9000 §3.2]), or the transport failed it, and the connection has not
/// ended. It is the one definition of this failure; the errors of the
/// operations that read wrap it as their source.
///
/// `E` is the failure of the layer's receiving end ([`ReceiveError`]), which
/// is the source: the code of the peer's RESET_STREAM is in it. The failure
/// of a stream is not a failure of the connection, so it has no code of its
/// own ([`ErrorCodeOf`]).
///
/// [`ReceiveError`]: crate::quic::ReceiveError
/// [RFC 9000 §3.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("the stream was reset or failed"))]
pub struct StreamReadError<E> {
    /// The failure of the layer's receiving end.
    pub source: E,
}

impl<E> ErrorCodeOf<ErrorCode> for StreamReadError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        None
    }
}

/// Why a GOAWAY frame cannot be sent ([RFC 9114 §5.2]).
///
/// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum SendGoawayError {
    /// The connection has ended: there is no control stream to send on.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
    /// The identifier is larger than that of the GOAWAY frame asked for
    /// before: an endpoint may only lower it ([RFC 9114 §5.2]).
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    #[snafu(display("a GOAWAY frame may not raise the identifier"))]
    Increased {
        /// The identifier asked for before.
        previous: GoawayId,
        /// The identifier asked for now.
        requested: GoawayId,
    },
    /// A server names a stream that no client opens a request on: only a
    /// client-initiated bidirectional stream is one ([RFC 9114 §5.2]).
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    #[snafu(display(
        "a GOAWAY frame of a server names a stream that no client opens a request on"
    ))]
    NotRequestStream {
        /// The identifier asked for.
        id: GoawayId,
    },
    /// A request was dispatched to the application of a server on a stream the
    /// identifier does not lie above, whether the application took it or it
    /// waits for [`accept_request`](crate::ConnectionHandle::accept_request):
    /// the frame would say that the request is not and will not be processed
    /// ([RFC 9114 §5.2]).
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    #[snafu(display("a request was dispatched that the GOAWAY frame would turn away"))]
    Accepted {
        /// The identifier asked for.
        id: GoawayId,
        /// The stream of the request with the highest identifier that was
        /// dispatched to the application.
        accepted: StreamId,
    },
}

/// A field section that QPACK cannot read with the state of this endpoint: its
/// prefix is not valid for the dynamic table, a field line is not valid, or a
/// line refers to a dynamic table entry that it may not use ([RFC 9204
/// §2.2.3], [RFC 9204 §4.5.1], [RFC 9204 §4.5.2]). The failure of QPACK is in
/// the source chain, for the log.
///
/// An error is equal to itself and to its clones: the failures that QPACK
/// reports are not compared with one another.
///
/// [RFC 9204 §2.2.3]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.3
/// [RFC 9204 §4.5.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5.1
/// [RFC 9204 §4.5.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5.2
#[derive(Clone, Debug)]
pub struct FieldSectionDecompressionError {
    /// The failure of the section: one that QPACK reports, never the size of
    /// the section.
    source: Arc<crate::head::DecodeHeadError>,
}

impl FieldSectionDecompressionError {
    pub(crate) fn new(source: crate::head::DecodeHeadError) -> Self {
        debug_assert!(
            !matches!(source, crate::head::DecodeHeadError::TooLarge),
            "a section over the size is not a failure of QPACK"
        );
        Self {
            source: Arc::new(source),
        }
    }
}

impl fmt::Display for FieldSectionDecompressionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("QPACK cannot read the field section")
    }
}

impl core::error::Error for FieldSectionDecompressionError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        Some(&*self.source)
    }
}

impl PartialEq for FieldSectionDecompressionError {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.source, &other.source)
    }
}

impl Eq for FieldSectionDecompressionError {}
