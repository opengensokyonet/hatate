//! The interface to QUIC that an HTTP/3 connection uses.
//!
//! The interface is one established layer of a QUIC connection ([RFC 9114
//! §3.2]): when the layer ends, the HTTP/3 connection on it ends with it,
//! with the state it had, including its control stream, its QPACK dynamic
//! table and its requests ([RFC 9001 §4.6.2]). What a stream carries goes
//! through the capabilities of `nitori_io` on the stream's receiver and
//! sink, not through this interface.
//!
//! The capabilities here are the ones the control and QPACK streams and the
//! request streams need. Urgency and the application protocol come with the
//! parts of the connection that use them, and so do datagrams: a layer that
//! sends and receives them implements [`DatagramLayer`] besides [`QuicLayer`],
//! and only the parts that use datagrams ask for it.
//!
//! [RFC 9114 §3.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-3.2
//! [RFC 9001 §4.6.2]: https://www.rfc-editor.org/rfc/rfc9001.html#section-4.6.2
use core::{fmt, future::Future};

use bytes::Bytes;
use hatate_wire::error_code::ErrorCode;
use nitori_call::Receiver;
use nitori_io::{Read, ReadChunk, Value, Write};
use sakuya_var_int::VarInt;
use snafu::Snafu;

use nitori_sync::IsExclusive;

mod close;
pub use close::{CloseReason, ConnectionClose};
mod final_size;
pub use final_size::{LargestReceivedOffset, LocalFinalSize, PeerFinalSize, PeerTermination};
mod shared;
pub(crate) use shared::SendReport;
pub use shared::{
    Committed, CommittedEnd, PeerStreamLimit, PrefixOptions, RequirePrefix, ResetError,
    ResetStreamAt, SharedRead, SharedWrite, StreamCredit, StreamDirection, WtLayer,
};
mod stream;
pub use stream::{
    AbortReading, FinishSending, PeerResetCode, PeerStopCode, ReceiveStream, ResetReceived,
    ResetStream, SendStream, StopSending, StreamIdentity,
};

/// The identifier of a QUIC stream ([RFC 9000 §2.1]).
///
/// [RFC 9000 §2.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-2.1
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamId(VarInt);

impl StreamId {
    /// The stream with the identifier `value`.
    pub const fn new(value: VarInt) -> Self {
        Self(value)
    }

    /// The identifier.
    pub const fn get(self) -> VarInt {
        self.0
    }
}

/// Why an established layer ended ([RFC 9001 §4.6.2], [RFC 9114 §3.3]).
///
/// [RFC 9001 §4.6.2]: https://www.rfc-editor.org/rfc/rfc9001.html#section-4.6.2
/// [RFC 9114 §3.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-3.3
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum LayerEnd {
    /// The server rejected the 0-RTT data this layer was built on, and the
    /// connection goes on with a new layer.
    ZeroRttRejected,
    /// The QUIC connection closed.
    ConnectionClosed {
        /// Why it closed.
        reason: CloseReason,
    },
}

impl fmt::Display for LayerEnd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroRttRejected => f.write_str("the server rejected the 0-RTT data"),
            Self::ConnectionClosed { reason } => reason.fmt(f),
        }
    }
}

/// The metadata of bytes read from a receiving end of the layer `Y`.
pub type Metadata<Y> = <<<Y as QuicLayer>::ReceiveStream as Receiver>::Family as Read>::Metadata;

/// The chunks the receiving ends of the layer `Y` give ([`ReadChunk`]).
pub type Chunk<Y> = <<<Y as QuicLayer>::ReceiveStream as Receiver>::Family as ReadChunk>::Chunk;

/// The failure of a read from a receiving end of the layer `Y`: the peer
/// reset the stream, or the transport failed it ([`ReceiveStream`], "Read
/// failures"). The failures of the streams the connection reads for the
/// application carry it as their source, so the application finds the code
/// of the peer's RESET_STREAM in it.
pub type ReceiveError<Y> = <<<Y as QuicLayer>::ReceiveStream as Receiver>::Family as Read>::Error;

/// The failure of a write to, or of finishing, a sending end of the layer
/// `Y`: the peer stopped the stream, or the layer ended ([`SendStream`],
/// "Write failures"). The failures of the streams the connection writes for
/// the application carry it as their source, so the application finds the
/// code of the peer's STOP_SENDING in it.
pub type SendError<Y> = <<<Y as QuicLayer>::SendStream as Receiver>::Family as Write<()>>::Error;

/// A bidirectional stream ([RFC 9000 §2.1]): the ends of its two
/// directions, which the connection reads and writes on their own.
///
/// [RFC 9000 §2.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-2.1
#[derive(Debug)]
pub struct BidirectionalStream<R, W> {
    /// The end that reads what the peer sends.
    pub receive: R,
    /// The end that sends to the peer.
    pub send: W,
}

/// An established layer of a QUIC connection, as an HTTP/3 connection uses it.
///
/// A layer is a handle: a clone is the same layer, so the connection's calls
/// each hold one and wait on it without borrowing the connection's state. It
/// is `'static`, as is what it gives: the failures of its streams are the
/// sources of the failures the connection reports ([`ReceiveError`],
/// [`SendError`]), and a source is `'static`.
/// What waits is a future of its own, with its own waker, so any number of
/// them may wait at once, on the same method or on different ones.
///
/// # Ownership of stream ends
///
/// Each end reports whether its holder has exclusive access to its
/// direction ([`IsExclusive`]). The peer and the opposite direction are not
/// other holders, and neither is transport state that cannot operate the
/// direction, such as the buffers a layer keeps after the application released
/// a sending end. An exclusive end is not necessarily open, and need not belong
/// with any other end.
///
/// HTTP/3 requires exclusive access when opening a request and before
/// dispatching an incoming stream. A protocol that takes over an end may
/// share it later.
///
/// # Cancellation
///
/// A future that accepts or opens a stream and is dropped before it gave the
/// stream loses nothing. A stream the peer opened and the future did not give
/// is left for the next accept, in the order they were opened. A stream the
/// future was about to open is not counted against the peer's stream limit,
/// or the count is given back ([RFC 9000 §4.6]): the next open takes the
/// place. The futures are woken when they can go on, and a future that was
/// woken and is dropped before it was polled does not leave another waiting
/// future unwoken. Dropping an open future must also withdraw its registered
/// waker or disconnect it from the waiting task immediately.
///
/// # Threads
///
/// With the `std` feature the connection is `Send` when the layer, its
/// streams and the futures of its methods are: an implementation for a host
/// that runs the connection on several threads makes the futures `Send`, as
/// well as the layer and the streams.
///
/// [RFC 9000 §4.6]: https://www.rfc-editor.org/rfc/rfc9000.html#section-4.6
pub trait QuicLayer: Clone + 'static {
    /// Why the layer can accept or open no more streams: it ended.
    type Error: fmt::Debug;
    /// The receiving end of a stream the peer opened, unidirectional or
    /// bidirectional, and of a bidirectional stream this endpoint opened.
    type ReceiveStream: ReceiveStream + IsExclusive;
    /// The sending end of a stream this endpoint opened, unidirectional or
    /// bidirectional, and of a bidirectional stream the peer opened.
    type SendStream: SendStream + IsExclusive;
    /// The share requirement that suits this layer when the host does not
    /// choose another
    /// ([`ConnectionChoices::StreamShare`](crate::ConnectionChoices::StreamShare)):
    /// [`LocalShare`](nitori_sync::LocalShare),
    /// [`SendShare`](nitori_sync::SendShare) or
    /// [`SyncShare`](nitori_sync::SyncShare). A layer whose streams work on
    /// several threads names one of the latter two. HTTP/3 itself shares no
    /// stream end; a part that does, such as WebTransport, asks for
    /// [`IntoShared`](nitori_sync::IntoShared) of the chosen one.
    type DefaultShare: 'static;

    /// The future of [`accept_unidirectional`](Self::accept_unidirectional).
    type AcceptUnidirectional<'a>: Future<Output = Result<Self::ReceiveStream, Self::Error>>
    where
        Self: 'a;
    /// The future of [`open_unidirectional`](Self::open_unidirectional).
    type OpenUnidirectional<'a>: Future<Output = Result<Self::SendStream, Self::Error>>
    where
        Self: 'a;
    /// The future of [`accept_bidirectional`](Self::accept_bidirectional).
    type AcceptBidirectional<'a>: Future<
        Output = Result<BidirectionalStream<Self::ReceiveStream, Self::SendStream>, Self::Error>,
    >
    where
        Self: 'a;
    /// The future of [`open_bidirectional`](Self::open_bidirectional).
    type OpenBidirectional<'a>: Future<
        Output = Result<BidirectionalStream<Self::ReceiveStream, Self::SendStream>, Self::Error>,
    >
    where
        Self: 'a;
    /// The future of [`ended`](Self::ended).
    type Ended<'a>: Future<Output = LayerEnd>
    where
        Self: 'a;

    /// Accepts a unidirectional stream the peer opened ([RFC 9114 §6.2]).
    ///
    /// Give each peer-opened stream once, in opening order within its
    /// class. This includes a lower stream opened implicitly by a higher
    /// stream ID, and a stream that is reset without sending any data.
    /// Reading can still be pending, at a FIN, or report the peer reset.
    /// Do not wait for the stream type or any application byte.
    ///
    /// The future is cancel safe, see the [trait](QuicLayer#cancellation).
    ///
    /// # Errors
    ///
    /// `Self::Error` once the layer has ended.
    ///
    /// [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
    fn accept_unidirectional(&self) -> Self::AcceptUnidirectional<'_>;

    /// Opens a unidirectional stream ([RFC 9114 §6.2]), waiting while the
    /// peer's stream limit allows no more.
    ///
    /// The future is cancel safe, see the [trait](QuicLayer#cancellation).
    ///
    /// # Errors
    ///
    /// `Self::Error` once the layer has ended.
    ///
    /// [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
    fn open_unidirectional(&self) -> Self::OpenUnidirectional<'_>;

    /// Accepts a bidirectional stream the peer opened ([RFC 9114 §6.1]).
    ///
    /// As for [`accept_unidirectional`](Self::accept_unidirectional), give
    /// each stream once in opening order, including implicitly opened
    /// streams and those with no data. A STOP_SENDING on this stream
    /// affects the local sending direction independently of reception.
    ///
    /// The future is cancel safe, see the [trait](QuicLayer#cancellation).
    ///
    /// # Errors
    ///
    /// `Self::Error` once the layer has ended.
    ///
    /// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
    fn accept_bidirectional(&self) -> Self::AcceptBidirectional<'_>;

    /// Opens a bidirectional stream ([RFC 9114 §6.1]), waiting while the
    /// peer's stream limit allows no more ([RFC 9000 §4.6]).
    ///
    /// The future is cancel safe, see the [trait](QuicLayer#cancellation).
    ///
    /// # Errors
    ///
    /// `Self::Error` once the layer has ended.
    ///
    /// [RFC 9000 §4.6]: https://www.rfc-editor.org/rfc/rfc9000.html#section-4.6
    /// [RFC 9114 §6.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1
    fn open_bidirectional(&self) -> Self::OpenBidirectional<'_>;

    /// Closes the connection with the application error `code`
    /// ([RFC 9114 §8]): a CONNECTION_CLOSE frame of the application kind.
    ///
    /// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
    fn close(&self, code: ErrorCode);

    /// Waits until the layer ends ([RFC 9001 §4.6.2]), and says how.
    ///
    /// [RFC 9001 §4.6.2]: https://www.rfc-editor.org/rfc/rfc9001.html#section-4.6.2
    fn ended(&self) -> Self::Ended<'_>;
}

/// Why a local HTTP/3 extension cannot use this QUIC layer.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum LocalTransportError<E> {
    /// The local parameter was absent or zero.
    #[snafu(display("this endpoint did not advertise a nonzero max_datagram_frame_size"))]
    DatagramsDisabled,
    /// This endpoint did not enable reliable resets.
    #[snafu(display("this endpoint did not advertise reset_stream_at"))]
    ResetStreamAtDisabled,
    /// The layer ended before the transport parameters could be checked.
    #[snafu(display("the QUIC layer ended before checking local transport parameters"))]
    LayerEnded {
        /// The layer's failure.
        error: E,
    },
}

/// A QUIC layer that sends and receives DATAGRAM frames ([RFC 9221]).
///
/// Only the parts of a connection that use datagrams ask for it: a layer for
/// a connection without them implements [`QuicLayer`] alone. Use
/// [`DatagramLayer::local_advertises_datagrams`] to check whether this
/// endpoint permits receipt ([RFC 9221 §3]).
///
/// Sending does not wait: DATAGRAM frames are not subject to flow control
/// ([RFC 9221 §5.3]), and when the connection is congested the sender
/// either delays or drops them ([RFC 9221 §5.4]), where waiting would only
/// add delay. Receiving is a future that gives the next datagram. The layer
/// gives no acknowledgement of a datagram and no notice of its loss
/// ([RFC 9221 §5.2] makes both optional).
///
/// # Cancellation
///
/// A future of [`receive_datagram`](Self::receive_datagram) that is dropped
/// before it gave a datagram loses nothing: the datagram is left for the
/// next receive, in the order the datagrams arrived. Any number of futures
/// may wait at once, each is given a datagram of its own, and a future that
/// was woken and is dropped before it was polled does not leave another
/// waiting future unwoken.
///
/// # Queues
///
/// The layer bounds the datagrams that wait to be received, and drops one
/// that arrives when the bound is reached ([RFC 9221 §5.3]); the bound is
/// its own. A datagram that was given to
/// [`send_datagram`](Self::send_datagram) and taken may still be dropped
/// before it is sent ([RFC 9221 §5.4]).
///
/// [RFC 9221]: https://www.rfc-editor.org/rfc/rfc9221.html
/// [RFC 9221 §3]: https://www.rfc-editor.org/rfc/rfc9221.html#section-3
/// [RFC 9221 §5.2]: https://www.rfc-editor.org/rfc/rfc9221.html#section-5.2
/// [RFC 9221 §5.3]: https://www.rfc-editor.org/rfc/rfc9221.html#section-5.3
/// [RFC 9221 §5.4]: https://www.rfc-editor.org/rfc/rfc9221.html#section-5.4
pub trait DatagramLayer: QuicLayer + PeerStreamLimit {
    /// What the layer tells of a datagram it received besides its payload,
    /// such as whether it came in 0-RTT data; `()` if nothing.
    type DatagramMetadata;

    /// The future of [`receive_datagram`](Self::receive_datagram): the whole
    /// payload of the datagram, without the frame's type and length, and its
    /// metadata.
    type ReceiveDatagram<'a>: Future<
        Output = Result<Value<Bytes, Self::DatagramMetadata>, Self::Error>,
    >
    where
        Self: 'a;

    /// Whether this endpoint advertised a nonzero `max_datagram_frame_size`
    /// in this handshake. An omitted parameter and zero both prohibit receipt.
    ///
    /// # Errors
    ///
    /// The layer has ended.
    fn local_advertises_datagrams(&self) -> Result<bool, Self::Error>;

    /// How large the payload of a datagram may be, or `None` if the peer takes
    /// no datagrams: it did not advertise a `max_datagram_frame_size` other
    /// than 0 ([RFC 9221 §3]).
    ///
    /// While the layer lives, a peer that takes datagrams goes on taking them,
    /// and what it takes does not shrink. In the layer of a client's 0-RTT
    /// data it can still grow, also from `None`, when the handshake completes.
    ///
    /// # Errors
    ///
    /// The layer has ended.
    ///
    /// [RFC 9221 §3]: https://www.rfc-editor.org/rfc/rfc9221.html#section-3
    fn datagram_frame_limits(&self) -> Result<Option<DatagramFrameLimits>, Self::Error>;

    /// Hands a datagram over to be sent, without waiting.
    ///
    /// `Ok` says only that the layer took the datagram: it may still drop it
    /// when the connection is congested ([RFC 9221 §5.4]).
    ///
    /// # Errors
    ///
    /// The layer did not take the datagram, see [`SendDatagramError`].
    ///
    /// [RFC 9221 §5.4]: https://www.rfc-editor.org/rfc/rfc9221.html#section-5.4
    fn send_datagram(&self, payload: Bytes) -> Result<(), SendDatagramError<Self::Error>>;

    /// Receives the next datagram the peer sent, in the order they arrived.
    ///
    /// The future is cancel safe, see the [trait](DatagramLayer#cancellation).
    ///
    /// # Errors
    ///
    /// `Self::Error` once the layer has ended. It is up to the implementation
    /// whether the datagrams that had arrived by then are given first.
    fn receive_datagram(&self) -> Self::ReceiveDatagram<'_>;
}

/// A QUIC layer whose peer may send RESET_STREAM_AT frames
/// ([draft-ietf-quic-reliable-stream-reset]).
///
/// Only the parts of a connection that need the extension ask for it, such
/// as WebTransport over HTTP/3, which requires both endpoints to enable it
/// ([draft-ietf-webtrans-http3-17 §3.1]): a layer for a connection without
/// them implements [`QuicLayer`] alone. Check this endpoint's advertisement
/// with [`ResetStreamAtLayer::local_advertises_reset_stream_at`].
///
/// Every sending direction of this layer implements [`ResetStreamAt`].
/// Check the peer's transport parameter before using the operation.
///
/// [draft-ietf-quic-reliable-stream-reset]: https://datatracker.ietf.org/doc/draft-ietf-quic-reliable-stream-reset/
/// [draft-ietf-webtrans-http3-17 §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
pub trait ResetStreamAtLayer: QuicLayer<SendStream: ResetStreamAt> {
    /// Whether this endpoint advertised `reset_stream_at` in this handshake.
    ///
    /// # Errors
    ///
    /// The layer has ended.
    fn local_advertises_reset_stream_at(&self) -> Result<bool, Self::Error>;

    /// Whether the peer advertised the `reset_stream_at` transport parameter,
    /// which has no value: it takes RESET_STREAM_AT frames.
    ///
    /// Once it is `true` it stays so while the layer lives. In the layer of a
    /// client's 0-RTT data it can still turn `true`, when the handshake
    /// completes.
    ///
    /// # Errors
    ///
    /// The layer has ended.
    fn peer_advertises_reset_stream_at(&self) -> Result<bool, Self::Error>;
}

/// What the payload of a datagram may hold ([`DatagramLayer::datagram_frame_limits`]),
/// in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DatagramFrameLimits {
    /// What fits every path in use: a datagram up to this size is not too
    /// large for the path whichever one carries it. Never above
    /// [`peer`](Self::peer). A layer that knows only the size of the current
    /// path gives that size.
    pub guaranteed: usize,
    /// What the peer's `max_datagram_frame_size` allows ([RFC 9221 §3]): a
    /// larger datagram is not taken. 0 when the peer takes only datagrams
    /// without a payload.
    ///
    /// The transport parameter counts the whole DATAGRAM frame, its type
    /// and its Length field with the payload; this is the payload alone,
    /// which the layer gives with those taken off. A layer does not give
    /// the value of the transport parameter as it is.
    ///
    /// [RFC 9221 §3]: https://www.rfc-editor.org/rfc/rfc9221.html#section-3
    pub peer: usize,
}

/// Why a [`DatagramLayer`] did not take a datagram to send; `E` is the
/// layer's [`Error`](QuicLayer::Error).
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
pub enum SendDatagramError<E> {
    /// The peer did not advertise a `max_datagram_frame_size` other than 0,
    /// so no datagram may be sent to it ([RFC 9221 §3]).
    ///
    /// [RFC 9221 §3]: https://www.rfc-editor.org/rfc/rfc9221.html#section-3
    #[snafu(display("the peer does not take datagrams"))]
    NotSupportedByPeer,
    /// The payload is larger than the peer's `max_datagram_frame_size`
    /// allows ([RFC 9221 §3]).
    ///
    /// [RFC 9221 §3]: https://www.rfc-editor.org/rfc/rfc9221.html#section-3
    #[snafu(display("a datagram larger than the {limit} bytes the peer takes"))]
    TooLarge {
        /// The largest payload the peer takes, in bytes.
        limit: usize,
    },
    /// The layer's queue of datagrams to send is full, and it takes no more.
    #[snafu(display("the queue of datagrams to send is full"))]
    QueueFull,
    /// The layer has ended.
    #[snafu(display("the layer has ended"))]
    LayerEnded {
        /// Why the layer ended, as its other operations report it.
        error: E,
    },
}
