//! What an HTTP/3 connection asks of the ends of a QUIC stream. Each
//! capability is a trait of its own, and [`ReceiveStream`] and [`SendStream`]
//! are the ends that have what every connection needs.
use core::task::{Context, Poll};

use hatate_wire::error_code::{ErrorCode, ErrorCodeOf};
use nitori_call::Receiver;
use nitori_io::{Combine, Read, ReadChunk, Skip, Write};

use super::StreamId;
#[cfg(doc)]
use super::{ReceiveError, ResetStreamAt, SendError};

/// An end of a stream that names it.
pub trait StreamIdentity {
    /// The identifier of the stream ([RFC 9000 §2.1]). For a stream the peer
    /// opened, it is what GOAWAY ([RFC 9114 §5.2]) and the session of an
    /// extension name.
    ///
    /// [RFC 9000 §2.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-2.1
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    fn stream_id(&self) -> StreamId;
}

impl<E: StreamIdentity + ?Sized> StreamIdentity for &mut E {
    fn stream_id(&self) -> StreamId {
        (**self).stream_id()
    }
}

/// Ask the peer to stop sending.
pub trait StopSending {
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

/// Give up reading a receiving direction that other handles may still hold.
///
/// [`stop_sending`](StopSending::stop_sending) only asks the peer to stop;
/// the bytes that arrived can still be read. This operation also ends the
/// reading at this endpoint, for a protocol that aborts a stream while the
/// application keeps a handle of it.
pub trait AbortReading {
    /// Gives up reading, for every handle of this direction.
    ///
    /// It asks the peer to stop sending with `code` if the peer may still
    /// send, discards the bytes that were not read, and wakes the reads that
    /// wait on any handle. Those reads and all later ones fail, with an error
    /// that says this endpoint gave the direction up. It also wakes what waits
    /// for a reset on any handle ([`ResetReceived::poll_reset_received`]),
    /// which ends with that failure.
    ///
    /// It does not wait and reports nothing, since a direction that is over
    /// needs nothing more: an end or a failure that a read already reported
    /// stays as it is, and nothing happens once the layer has ended. If the
    /// peer was asked to stop before, it is not asked again, so the code it
    /// sees can be another than `code`.
    fn abort_reading(&mut self, code: ErrorCode);

    /// Whether the reading of this direction is over, on every handle: a read
    /// reported the end of the stream, or that the peer reset it, or this
    /// endpoint gave the direction up, or the layer ended.
    ///
    /// An end or a reset that arrived does not count before a read reports it,
    /// nor does [`stop_sending`](StopSending::stop_sending), after which the
    /// bytes that arrived can still be read. Asking reads nothing and keeps no
    /// waker. Once it is over it stays so.
    fn reading_ended(&self) -> bool;
}

/// Wait for the peer to reset a receiving direction, without reading.
///
/// A read cannot wait for that while bytes are left to read: it gives the
/// bytes. A reader that waits for something else, and leaves the bytes to the
/// flow control of the transport meanwhile, learns of the reset from this.
pub trait ResetReceived {
    /// The failure of a read.
    type Error;

    /// Waits until the peer has reset the stream, or its reads fail for another
    /// reason, and gives the failure. It reads nothing. Another handle that
    /// gives up reading ([`AbortReading::abort_reading`]) is such a reason: it
    /// wakes this wait, which ends with the failure of the reads.
    ///
    /// While bytes are left that a reset keeps ([`ResetStreamAt`]), it goes
    /// on waiting, as the reads give those bytes first. The end of the stream
    /// is no failure: it waits then as well, without an end.
    ///
    /// The failure is not used up: a read reports it too. Whether the reads
    /// give the bytes that arrived before the reset first is up to the
    /// implementation, and so is whether they report the reset or the failure
    /// of the layer once the layer has ended too.
    ///
    /// A handle keeps one waker for this, which a later call replaces. The
    /// wakers of its reads are kept apart, so neither wait takes the place of the
    /// other. A wait that is given up leaves its last waker, which may still be
    /// woken once.
    fn poll_reset_received(&mut self, cx: &mut Context<'_>) -> Poll<Self::Error>;
}

/// Tells whether a failure `E` of a receiving end is the peer's reset, which
/// is independent of the HTTP/3 code of a transport failure. It looks at the
/// error only.
pub trait PeerResetCode<E> {
    /// The code of the reset the peer sent, if this error reports one.
    fn reset_code(error: &E) -> Option<ErrorCode>;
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
        Family: Read<Error: ErrorCodeOf<ErrorCode> + core::error::Error + 'static>
                    + ReadChunk
                    + Skip<Count = usize>,
    > + StreamIdentity
    + StopSending
    + AbortReading
    + ResetReceived<Error = <<Self as Receiver>::Family as Read>::Error>
    + PeerResetCode<<<Self as Receiver>::Family as Read>::Error>
    + Unpin
{
}

impl<S> ReceiveStream for S where
    S: Receiver<
            Family: Read<Error: ErrorCodeOf<ErrorCode> + core::error::Error + 'static>
                        + ReadChunk
                        + Skip<Count = usize>,
        > + StreamIdentity
        + StopSending
        + AbortReading
        + ResetReceived<Error = <<S as Receiver>::Family as Read>::Error>
        + PeerResetCode<<<S as Receiver>::Family as Read>::Error>
        + Unpin
{
}

/// End a sending direction in order.
pub trait FinishSending {
    /// Why the direction cannot be ended: it cannot be written any more.
    type Error;

    /// Ends what is written to the stream: the last STREAM frame carries the
    /// FIN bit ([RFC 9000 §3.1]). Nothing is written after it. A direction that
    /// was finished or reset before keeps the end it has.
    ///
    /// # Errors
    ///
    /// The failure of a write: the stream cannot be written any more.
    ///
    /// [RFC 9000 §3.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-3.1
    fn finish(&mut self) -> Result<(), Self::Error>;
}

/// Reset a sending direction.
pub trait ResetStream {
    /// Abandons the sending end with the application error `code`: a
    /// RESET_STREAM frame ([RFC 9114 §8]). It takes the place of a FIN that the
    /// peer has not acknowledged. A reset made before keeps its code. If that one
    /// keeps a reliable prefix ([`ResetStreamAt`]) and has the code `code`, it is
    /// up to the implementation whether the prefix stays reliable, so a caller
    /// that needs the prefix does not reset the stream again with this.
    ///
    /// When other handles share the sending end, this wakes the writes that
    /// wait on any of them, which then fail.
    ///
    /// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
    fn reset(&mut self, code: ErrorCode);
}

/// Tells whether a failure `E` of a sending end is the peer's STOP_SENDING.
/// It looks at the error only.
pub trait PeerStopCode<E> {
    /// The code of the peer's STOP_SENDING, if that is what this error
    /// reports.
    fn stop_code(error: &E) -> Option<ErrorCode>;
}

/// The sending end of a stream, of a unidirectional stream this endpoint
/// opened or of either kind of bidirectional stream.
///
/// The bytes are written through [`Write`] on the family of its receiver,
/// and [`finish`](FinishSending::finish) ends them.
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
/// does not close the layer, and drops as they are the sending ends of the
/// requests that wait to be taken, and of the WebTransport data streams whose
/// header is not whole yet.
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
    Receiver<Family: Write<(), Report: Combine, Error: core::error::Error + 'static>>
    + StreamIdentity
    + FinishSending<Error = <<Self as Receiver>::Family as Write<()>>::Error>
    + ResetStream
    + Unpin
{
}

impl<S> SendStream for S where
    S: Receiver<Family: Write<(), Report: Combine, Error: core::error::Error + 'static>>
        + StreamIdentity
        + FinishSending<Error = <<S as Receiver>::Family as Write<()>>::Error>
        + ResetStream
        + Unpin
{
}
