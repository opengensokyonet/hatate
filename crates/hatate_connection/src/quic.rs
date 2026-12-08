//! The interface to QUIC that an HTTP/3 connection uses.
//!
//! The interface is one established layer of a QUIC connection ([RFC 9114
//! §3.2]): when the layer ends, the HTTP/3 connection on it ends with it,
//! with the state it had, including its control stream, its QPACK dynamic
//! table and its requests ([RFC 9001 §4.6.2]). What a stream carries goes
//! through the capabilities of `nitori_io` on the stream's receiver and
//! sink, not through this interface.
//!
//! The capabilities here are the ones the control and QPACK streams need.
//! Streams that carry requests, urgency, 0-RTT marks, the application
//! protocol and datagrams come with the parts of the connection that use
//! them.
//!
//! [RFC 9114 §3.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-3.2
//! [RFC 9001 §4.6.2]: https://www.rfc-editor.org/rfc/rfc9001.html#section-4.6.2
use core::{
    fmt,
    task::{Context, Poll},
};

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

/// An established layer of a QUIC connection, as an HTTP/3 connection uses it.
///
/// Every capability that waits is in the `poll` form, like the capabilities
/// of `nitori_io`, so that a call of the connection's driver can wait on
/// it with `poll_fn`, and the waker it registers is the call's own.
pub trait QuicLayer {
    /// Why the layer can accept or open no more streams: it ended.
    type Error: fmt::Debug;
    /// The receiving end of a unidirectional stream the peer opened.
    type ReceiveStream: ReceiveStream;
    /// The sending end of a unidirectional stream this endpoint opened.
    type SendStream: SendStream;

    /// Accepts a unidirectional stream the peer opened ([RFC 9114 §6.2]).
    ///
    /// `Pending` registers the waker of `cx`. A stream is given once it is
    /// opened, which is no sooner than its first frame arrives.
    ///
    /// # Errors
    ///
    /// `Self::Error` once the layer has ended.
    ///
    /// [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
    fn poll_accept_unidirectional(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::ReceiveStream, Self::Error>>;

    /// Opens a unidirectional stream ([RFC 9114 §6.2]), waiting while the
    /// peer's stream limit allows no more.
    ///
    /// # Errors
    ///
    /// `Self::Error` once the layer has ended.
    ///
    /// [RFC 9114 §6.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2
    fn poll_open_unidirectional(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Self::SendStream, Self::Error>>;

    /// Closes the connection with the application error `code`
    /// ([RFC 9114 §8]): a CONNECTION_CLOSE frame of the application kind.
    ///
    /// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
    fn close(&mut self, code: ErrorCode);

    /// Waits until the layer ends ([RFC 9001 §4.6.2]), and says how.
    ///
    /// [RFC 9001 §4.6.2]: https://www.rfc-editor.org/rfc/rfc9001.html#section-4.6.2
    fn poll_ended(&mut self, cx: &mut Context<'_>) -> Poll<LayerEnd>;
}

/// The receiving end of a unidirectional stream.
///
/// The bytes of the stream are read through [`Read`], [`ReadChunk`] and
/// [`Skip`] on the family of its receiver. A failure of the stream is one
/// the connection can attach a code to; the end of the stream is the end of
/// what it reads.
pub trait ReceiveStream:
    Receiver<
        Family: Read<Metadata = (), Error: ErrorCodeOf<ErrorCode> + fmt::Debug>
                    + ReadChunk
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
    /// stream whose type it does not know uses it ([RFC 9114 §6.2.3]).
    ///
    /// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
    /// [RFC 9114 §6.2.3]: https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.3
    fn stop_sending(&mut self, code: ErrorCode);
}

/// The sending end of a unidirectional stream.
///
/// The bytes are written through [`Write`] on the family of its receiver.
/// Dropping the stream does not finish it: a stream of a connection that
/// stays open for as long as the connection does.
pub trait SendStream:
    Receiver<Family: Write<(), Report: Combine, Error: fmt::Debug>> + Unpin
{
    /// The identifier of the stream ([RFC 9000 §2.1]).
    ///
    /// [RFC 9000 §2.1]: https://www.rfc-editor.org/rfc/rfc9000.html#section-2.1
    fn stream_id(&self) -> StreamId;

    /// Abandons the sending end with the application error `code`: a
    /// RESET_STREAM frame ([RFC 9114 §8]).
    ///
    /// [RFC 9114 §8]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8
    fn reset(&mut self, code: ErrorCode);
}
