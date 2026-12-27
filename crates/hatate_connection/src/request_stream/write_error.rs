//! Why a frame could not be written to a request stream, and why the message
//! could not be finished.
use hatate_wire::frame::{GoawayId, codec::ShortPayloadError};
use iku_semantics::field::FieldName;
use sakuya_var_int::VarInt;
use snafu::Snafu;

use crate::{
    WrongPseudoHeadersError,
    error::{ConnectionEndedError, MalformedMessageError, StreamWriteError},
    message::Interrupted,
};

/// A field that HTTP/3 does not carry: `connection`, `proxy-connection`,
/// `keep-alive`, `te`, `transfer-encoding` or `upgrade` ([RFC 9114 §4.2],
/// [RFC 9110 §7.6.1]). `te` is one only where it does not hold nothing but
/// `trailers` in a request.
///
/// [RFC 9110 §7.6.1]: https://www.rfc-editor.org/rfc/rfc9110.html#section-7.6.1
/// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectionSpecificFieldName(FieldName);

impl ConnectionSpecificFieldName {
    /// The name `name`, which the caller has found to be one of a field that
    /// HTTP/3 does not carry.
    pub(super) const fn new(name: FieldName) -> Self {
        Self(name)
    }

    /// The name of the field.
    pub const fn name(&self) -> &FieldName {
        &self.0
    }
}

/// Why encoding a [`HeadersFrame`], a [`Data`] or a [`DataFrameHead`] into a
/// [`RequestStreamWriter`] wrote no frame, or wrote it incompletely.
///
/// `W` is the failure of the layer's sending end of the stream
/// ([`SendError`](crate::quic::SendError)): the source of
/// [`Stream`](Self::Stream), with the code of the peer's STOP_SENDING in it.
/// `L` is why querying the DATA payload length fails and `E` why writing
/// the payload fails. Both are `!` for a [`HeadersFrame`].
///
/// A request that a GOAWAY frame turns away ([`Goaway`](Self::Goaway)) and
/// the failures that the writer finds in what it is given
/// ([`DataBeforeHead`](Self::DataBeforeHead),
/// [`FrameAfterTrailers`](Self::FrameAfterTrailers),
/// [`HeadersInTunnel`](Self::HeadersInTunnel),
/// [`MisplacedPseudoHeaders`](Self::MisplacedPseudoHeaders),
/// [`ConnectionSpecificField`](Self::ConnectionSpecificField),
/// [`ConnectInStandardRequest`](Self::ConnectInStandardRequest),
/// [`ExtendedConnectNotEnabled`](Self::ExtendedConnectNotEnabled),
/// [`SwitchingProtocols`](Self::SwitchingProtocols),
/// [`Malformed`](Self::Malformed)) are found before
/// anything is written: the writer is as it was, and a frame that breaks
/// no rule may be written in its place. If the request was aborted or the
/// connection ended by then, the write fails with that. A failure after
/// something was written ([`PayloadLength`](Self::PayloadLength),
/// [`Payload`](Self::Payload)) leaves the stream inside a frame, so the writer
/// is abandoned: it writes no more, and later writes are
/// [`Interrupted`](Self::Interrupted).
///
/// [`Data`]: crate::Data
/// [`DataFrameHead`]: crate::DataFrameHead
/// [`HeadersFrame`]: crate::HeadersFrame
/// [`RequestStreamWriter`]: crate::RequestStreamWriter
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum WriteRequestStreamError<W, L = !, E = !> {
    /// The sending end of the stream cannot be written any more: the peer
    /// stopped it, or the transport failed it, and the connection has not
    /// ended. The source has the failure of the layer, and with it the code
    /// of the peer's STOP_SENDING.
    #[snafu(transparent)]
    Stream {
        /// What failed.
        source: StreamWriteError<W>,
    },
    /// The connection has ended.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
    /// An earlier write was dropped before it completed, or failed inside a
    /// frame: the writer may have written part of a frame, and writes no
    /// more. Or this write had written nothing yet when another one took its
    /// place, on an [`HttpSend`](crate::HttpSend) that is lent to each poll on
    /// its own. That does not abandon the writer, and the other write goes on.
    #[snafu(display("an earlier write did not complete"))]
    Interrupted,
    /// This request has no HTTP datagram semantics, but a datagram arrived
    /// while its receiving direction was open ([RFC 9297 §2]). The connection
    /// finds that from the head of a request that is not an extended CONNECT,
    /// unless the application answers for its datagrams. Of an extended CONNECT
    /// request only the application says so. No response decides it.
    /// Finding it after a datagram came aborts the request as a later arrival
    /// does. The connection then resets the sending direction with
    /// H3_DATAGRAM_ERROR at once if it is open, whoever holds it, and wakes a
    /// write that waits. It aborts the opposite direction the same way.
    ///
    /// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
    #[snafu(display("an HTTP datagram came for a request without datagram semantics"))]
    DatagramWithoutSemantics,
    /// A protocol part aborted the stream because the peer did not keep to
    /// the flow control of a WebTransport session. The connection then resets
    /// the sending direction with
    /// [`WT_FLOW_CONTROL_ERROR`](hatate_wire_web_transport::WT_FLOW_CONTROL_ERROR)
    /// at once if it is open, whoever holds it.
    #[snafu(display("the stream was aborted for a WebTransport flow control error"))]
    WtFlowControl,
    /// The server sent a GOAWAY frame whose identifier is not above this
    /// stream, before the head of the request was written: the server would
    /// turn the request away, which may be sent again on another connection
    /// ([RFC 9114 §5.2]). A request on a lower stream is still written, and
    /// so is the rest of one whose head was.
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    #[snafu(display("the server sent a GOAWAY frame that turns this request away"))]
    Goaway {
        /// The identifier of the last GOAWAY frame.
        goaway: GoawayId,
    },
    /// A DATA frame is written before the head of the message: the HEADERS
    /// frame of a request that a client writes, or the final response that a
    /// server writes ([RFC 9114 §4.1]).
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    #[snafu(display("a DATA frame is written before the head of the message"))]
    DataBeforeHead,
    /// A frame is written after the trailers, which end the message
    /// ([RFC 9114 §4.1]).
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    #[snafu(display("a frame is written after the trailers"))]
    FrameAfterTrailers,
    /// A HEADERS frame is written in the tunnel of a CONNECT request, after
    /// its head and the successful response: only DATA frames follow
    /// ([RFC 9114 §4.4]).
    ///
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    #[snafu(display("a HEADERS frame is written in a CONNECT tunnel"))]
    HeadersInTunnel,
    /// The pseudo-header fields are of another kind than this position of the
    /// stream has: a request on the stream of a server, a response on that
    /// of a client, pseudo-header fields in the trailers, or trailers where
    /// the head is due ([RFC 9114 §4.3]).
    ///
    /// [RFC 9114 §4.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3
    #[snafu(display("the pseudo-header fields are not those of this position of the stream"))]
    MisplacedPseudoHeaders {
        /// What the headers are, and what the position takes.
        source: WrongPseudoHeadersError,
    },
    /// The headers have a field that HTTP/3 does not carry, which the
    /// receiver takes for malformed ([RFC 9114 §4.2]). Writing a head that
    /// was converted from a head of `iku_semantics` ([`Headers::from`])
    /// leaves such fields out.
    ///
    /// [`Headers::from`]: crate::Headers
    /// [RFC 9114 §4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2
    #[snafu(display("the headers have a field that HTTP/3 does not carry"))]
    ConnectionSpecificField {
        /// The name of the field.
        name: ConnectionSpecificFieldName,
    },
    /// A request of the standard form has the method CONNECT, which has the
    /// forms of its own ([RFC 9114 §4.4], [RFC 9220 §3]).
    ///
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    /// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
    #[snafu(display("a request of the standard form has the method CONNECT"))]
    ConnectInStandardRequest,
    /// The peer has not yet sent its complete SETTINGS frame. No bytes
    /// were written and the same stream can be used for a later attempt.
    #[snafu(display("the peer's settings have not arrived"))]
    SettingsPending,
    /// The request has `:protocol`, and the peer did not enable it with
    /// SETTINGS_ENABLE_CONNECT_PROTOCOL: it takes the request for malformed
    /// ([RFC 8441 §3], [RFC 9220 §3]).
    ///
    /// [RFC 8441 §3]: https://www.rfc-editor.org/rfc/rfc8441.html#section-3
    /// [RFC 9220 §3]: https://www.rfc-editor.org/rfc/rfc9220.html#section-3
    #[snafu(display("the peer did not enable the extended CONNECT"))]
    ExtendedConnectNotEnabled,
    /// A response has the status 101, which HTTP/3 does not have
    /// ([RFC 9114 §4.5]).
    ///
    /// [RFC 9114 §4.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5
    #[snafu(display("HTTP/3 has no 101 response"))]
    SwitchingProtocols,
    /// The head would make a message that the peer takes for malformed
    /// ([RFC 9114 §4.1.2]): a rule of the head that the reader of a request
    /// stream holds what it reads to, which the source names. They are the
    /// rules of `:authority` and the Host field, of the authority of an
    /// `http` or `https` request and of a CONNECT, and of the Content-Length
    /// fields ([RFC 9114 §4.3.1], [RFC 9114 §4.4], [RFC 9110 §8.6]).
    ///
    /// [RFC 9110 §8.6]: https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6
    /// [RFC 9114 §4.1.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2
    /// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
    /// [RFC 9114 §4.4]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.4
    #[snafu(display("the head would make a malformed message"))]
    Malformed {
        /// The rule it breaks.
        source: MalformedMessageError,
    },
    /// The DATA payload's access failed to report its exact remaining
    /// length, which the frame states before the payload ([RFC 9114 §7.1]).
    /// A source can fail this query. Bytes passed directly cannot.
    ///
    /// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
    #[snafu(display("the payload of a DATA frame cannot tell its length"))]
    PayloadLengthUnknown {
        /// The remainder error of the access.
        source: L,
    },
    /// The payload of a DATA frame is longer than a frame can state
    /// ([RFC 9000 §16]).
    ///
    /// [RFC 9000 §16]: https://www.rfc-editor.org/rfc/rfc9000.html#section-16
    #[snafu(display("the payload of a DATA frame is {length} bytes long, which is too long"))]
    PayloadTooLong {
        /// The length it told.
        length: u128,
    },
    /// The payload of a DATA frame wrote fewer bytes than the length it
    /// told, which the frame stated: the frame is cut short, and the writer
    /// is abandoned.
    #[snafu(display("the payload of a DATA frame wrote fewer bytes than its length"))]
    PayloadLength {
        /// The length it told, and the bytes it did not write.
        source: ShortPayloadError<VarInt>,
    },
    /// The payload of a DATA frame failed to write: it is cut short, and the
    /// writer is abandoned.
    #[snafu(display("the payload of a DATA frame failed to write"))]
    Payload {
        /// What failed.
        source: E,
    },
}

impl<W, L, E> Interrupted for WriteRequestStreamError<W, L, E> {
    fn interrupted() -> Self {
        Self::Interrupted
    }

    fn aborted(reason: crate::protocol::RequestAbort) -> Self {
        match reason {
            crate::protocol::RequestAbort::DatagramWithoutSemantics => {
                Self::DatagramWithoutSemantics
            }
            crate::protocol::RequestAbort::WtFlowControl => Self::WtFlowControl,
        }
    }
}

/// Why [`RequestStreamWriter::finish`] did not end the message.
///
/// `W` is the failure of the layer's sending end of the stream
/// ([`SendError`](crate::quic::SendError)), the source of
/// [`Stream`](Self::Stream).
///
/// [`RequestStreamWriter::finish`]: crate::RequestStreamWriter::finish
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum FinishRequestStreamError<W> {
    /// The message is not complete: the client wrote no request head, or the
    /// server wrote no final response ([RFC 9114 §4.1]). The stream is reset
    /// with H3_REQUEST_CANCELLED, as for a writer that is dropped.
    ///
    /// [RFC 9114 §4.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1
    #[snafu(display("the message is not complete"))]
    Incomplete,
    /// The sending end of the stream cannot be written any more: the peer
    /// stopped it, or the transport failed it, and the connection has not
    /// ended. The stream is reset with H3_REQUEST_CANCELLED.
    #[snafu(transparent)]
    Stream {
        /// What failed.
        source: StreamWriteError<W>,
    },
    /// The connection has ended.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
    /// An earlier write was dropped before it completed, or failed inside a
    /// DATA frame: the stream is left inside a frame, and is reset with
    /// H3_REQUEST_CANCELLED.
    #[snafu(display("an earlier write did not complete"))]
    Interrupted,
    /// The stream was aborted with H3_DATAGRAM_ERROR because an HTTP
    /// datagram came for a request without datagram semantics, as for
    /// [`WriteRequestStreamError::DatagramWithoutSemantics`]: the message is
    /// not finished.
    #[snafu(display("an HTTP datagram came for a request without datagram semantics"))]
    DatagramWithoutSemantics,
    /// The stream was aborted for a WebTransport flow control error, as for
    /// [`WriteRequestStreamError::WtFlowControl`]: the message is not
    /// finished.
    #[snafu(display("the stream was aborted for a WebTransport flow control error"))]
    WtFlowControl,
}

impl<W> Interrupted for FinishRequestStreamError<W> {
    fn interrupted() -> Self {
        Self::Interrupted
    }

    fn aborted(reason: crate::protocol::RequestAbort) -> Self {
        match reason {
            crate::protocol::RequestAbort::DatagramWithoutSemantics => {
                Self::DatagramWithoutSemantics
            }
            crate::protocol::RequestAbort::WtFlowControl => Self::WtFlowControl,
        }
    }
}
