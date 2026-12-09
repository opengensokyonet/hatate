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
//! request streams need. Urgency, 0-RTT marks, the application protocol and
//! datagrams come with the parts of the connection that use them.
//!
//! [RFC 9114 §3.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-3.2
//! [RFC 9001 §4.6.2]: https://www.rfc-editor.org/rfc/rfc9001.html#section-4.6.2
use core::{fmt, future::Future};

use hatate_wire::error_code::{ErrorCode, ErrorCodeOf};
use nitori_call::Receiver;
use nitori_io::{Combine, Read, ReadChunk, Skip, Write};
use sakuya_var_int::VarInt;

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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LayerEnd {
    /// The server rejected the 0-RTT data this layer was built on, and the
    /// connection goes on with a new layer.
    ZeroRttRejected,
    /// The connection closed: by either endpoint, by an error, or by idle
    /// timeout.
    ConnectionClosed,
}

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
/// # Cancellation
///
/// A future that accepts or opens a stream and is dropped before it gave the
/// stream loses nothing. A stream the peer opened and the future did not give
/// is left for the next accept, in the order they were opened. A stream the
/// future was about to open is not counted against the peer's stream limit,
/// or the count is given back ([RFC 9000 §4.6]): the next open takes the
/// place. The futures are woken when they can go on, and a future that was
/// woken and is dropped before it was polled does not leave another waiting
/// future unwoken.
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
    type ReceiveStream: ReceiveStream;
    /// The sending end of a stream this endpoint opened, unidirectional or
    /// bidirectional, and of a bidirectional stream the peer opened.
    type SendStream: SendStream;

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
    /// A stream is given once it is opened: no sooner than the first QUIC
    /// STREAM frame of it arrives ([RFC 9000 §3.2]), which may carry no byte
    /// yet, so the stream may have nothing to read, or only its end.
    ///
    /// The future is cancel safe, see the [trait](QuicLayer#cancellation).
    ///
    /// # Errors
    ///
    /// `Self::Error` once the layer has ended.
    ///
    /// [RFC 9000 §3.2]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.2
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
    /// As for [`accept_unidirectional`](Self::accept_unidirectional), the
    /// stream is given once it is opened, which is no sooner than the first
    /// QUIC STREAM frame of it arrives, and may be before any byte of it.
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

/// The receiving end of a stream, of a unidirectional stream the peer opened
/// or of either kind of bidirectional stream.
///
/// The bytes of the stream are read through [`Read`], [`ReadChunk`] and
/// [`Skip`] on the family of its receiver; the end of the stream is the end
/// of what it reads.
///
/// # Read failures
///
/// The `error_code` of a read error is the code of a failure of the
/// transport itself, if the implementation can name one, and `None`
/// otherwise. A reset of the stream by the peer is not a failure of the
/// transport: the implementation does not turn it into a code of its own,
/// and the application code of the peer's RESET_STREAM is not what
/// `error_code` returns. The connection reads no code from a read error of
/// the streams it reads itself: a read error, like the end, of the peer's
/// control stream or of either of its QPACK streams closes the connection
/// with H3_CLOSED_CRITICAL_STREAM ([RFC 9114 §6.2.1], [RFC 9204 §4.2]),
/// and one of a stream whose type it has not read yet is no failure of the
/// connection.
///
/// A read error is a [`core::error::Error`]: a read of a request stream that
/// fails gives it to the application as the source of the failure
/// ([`ReceiveError`]), with the code of the peer's RESET_STREAM in it, which
/// the application needs to tell a request the server rejected from other
/// resets ([RFC 9114 §4.1.1]).
///
/// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
/// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
/// [RFC 9204 §4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
pub trait ReceiveStream:
    Receiver<
        Family: Read<
            Metadata = (),
            Error: ErrorCodeOf<ErrorCode> + core::error::Error + 'static,
        > + ReadChunk
                    + Skip<Count = usize>,
    > + Unpin
{
    /// The identifier of the stream ([RFC 9000 §2.1]), for a stream the
    /// peer opened: what GOAWAY ([RFC 9114 §5.2]) and the session of an
    /// extension name.
    ///
    /// [RFC 9000 §2.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-2.1
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    fn stream_id(&self) -> StreamId;

    /// Stops the peer from sending on the stream with the application error
    /// `code`: a STOP_SENDING frame ([RFC 9114 §8]). The receiver of a
    /// stream whose type it does not know uses it ([RFC 9114 §6.2]), and a
    /// server that turns a request away ([RFC 9114 §4.1.1]).
    ///
    /// [RFC 9114 §4.1.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1
    /// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
    /// [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
    fn stop_sending(&mut self, code: ErrorCode);
}

/// The sending end of a stream, of a unidirectional stream this endpoint
/// opened or of either kind of bidirectional stream.
///
/// The bytes are written through [`Write`] on the family of its receiver,
/// and [`finish`](Self::finish) ends them.
///
/// # Dropping
///
/// What dropping a sending end that was neither finished nor reset does is
/// the implementation's. The connection drops one so only with its driver
/// once the connection has ended, whether the layer ended, the connection
/// failed or the application closed it: the layer is closed then. Every other
/// end it holds, it finishes or resets, except that a driver dropped before
/// the connection ended, which is a `ConnectionDriver` the host drops itself
/// and not through a [`SharedConnectionDriver`](crate::SharedConnectionDriver),
/// does not close the layer, and drops the sending ends of the requests that
/// wait to be taken as they are.
///
/// # Write failures
///
/// A write, or `finish`, fails when the stream cannot be written any more:
/// the peer stopped it (STOP_SENDING, [RFC 9000 §3.5]), or the layer ended.
/// There is no other way to learn of a STOP_SENDING: the failure of the
/// next write or `finish` is it. The connection treats the failure of a
/// write to one of its critical streams as a failure of the connection
/// ([RFC 9114 §6.2.1], [RFC 9204 §4.2]), unless the layer has ended.
///
/// A write error is a [`core::error::Error`]: a write of a request stream
/// that fails gives it to the application as the source of the failure
/// ([`SendError`]), with the code of the peer's STOP_SENDING in it.
///
/// Wakers are registered as for the capabilities of `nitori_io`.
///
/// [RFC 9000 §3.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.5
/// [RFC 9114 §6.2.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1
/// [RFC 9204 §4.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2
pub trait SendStream:
    Receiver<Family: Write<(), Report: Combine, Error: core::error::Error + 'static>> + Unpin
{
    /// The identifier of the stream ([RFC 9000 §2.1]).
    ///
    /// [RFC 9000 §2.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-2.1
    fn stream_id(&self) -> StreamId;

    /// Ends what is written to the stream: the last STREAM frame carries the
    /// FIN bit ([RFC 9000 §3.1]). Nothing is written after it.
    ///
    /// # Errors
    ///
    /// The failure of a write: the stream cannot be written any more.
    ///
    /// [RFC 9000 §3.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.1
    fn finish(&mut self) -> Result<(), <Self::Family as Write<()>>::Error>;

    /// Abandons the sending end with the application error `code`: a
    /// RESET_STREAM frame ([RFC 9114 §8]).
    ///
    /// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
    fn reset(&mut self, code: ErrorCode);
}
