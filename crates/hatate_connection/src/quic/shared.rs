//! Optional stream capabilities of a WebTransport layer.
use hatate_wire::error_code::ErrorCode;
use nitori_call::Receiver;
use nitori_io::{Read, Write};
use nitori_sync::IntoShared;
use sakuya_var_int::VarInt;

#[cfg(doc)]
use super::ResetStream;
use super::{
    DatagramLayer, LargestReceivedOffset, LocalFinalSize, Metadata, PeerFinalSize, PeerStopCode,
    QuicLayer, ReceiveError, ReceiveStream, ResetStreamAtLayer, SendError, SendStream,
};

/// The receiving direction of the layer `Y` once shared as `R` requires.
/// Every clone reads and stops the same direction, and keeps the stream
/// identifier and the read progress of the end it was made of.
pub type SharedRead<Y, R> = <<Y as QuicLayer>::ReceiveStream as IntoShared<R>>::Shared;
/// The sending direction of the layer `Y` once shared as `R` requires.
/// Every clone writes, finishes and resets the same direction, and keeps the
/// stream identifier and the write progress of the end it was made of.
pub type SharedWrite<Y, R> = <<Y as QuicLayer>::SendStream as IntoShared<R>>::Shared;

/// What a write to a sending end of the layer `Y` reports.
pub(crate) type SendReport<Y> =
    <<<Y as QuicLayer>::SendStream as Receiver>::Family as Write<()>>::Report;

/// Reset a sending direction while keeping a reliable prefix.
pub trait ResetStreamAt {
    /// Why the transport could not accept the reset.
    type ResetError: core::error::Error + 'static;

    /// Retain the first `reliable_size` octets measured from stream start.
    /// Success means the transport accepted the reset, without implying
    /// acknowledgement by the receiver.
    ///
    /// # Errors
    ///
    /// Returns the transport's refusal, including a change of code, an
    /// increase of a previously chosen reliable size, or a reliable size past
    /// what was written.
    fn reset_stream_at(
        &mut self,
        code: ErrorCode,
        reliable_size: VarInt,
    ) -> Result<(), Self::ResetError>;
}

/// The same reset failure before and after sharing the sending direction.
pub type ResetError<Y> = <<Y as QuicLayer>::SendStream as ResetStreamAt>::ResetError;

/// The end that the peer acknowledged in full.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommittedEnd {
    /// The peer acknowledged the stream through FIN.
    Fin,
    /// The peer acknowledged the reset and its reliable prefix.
    Reset {
        /// The application error on the reset.
        code: ErrorCode,
        /// The number of bytes delivered reliably from the stream start.
        reliable_size: VarInt,
    },
}

/// The terminal result remains observable on every clone, even after
/// delivery of another peer signal. A pending observer may be replaced.
///
/// Once the layer has ended, it is up to the implementation whether an
/// acknowledgement that no clone had observed by then is still reported, or
/// the failure of the layer instead.
pub trait Committed {
    /// Why the sending direction could not reach an acknowledged end.
    type Error: core::error::Error + 'static;
    /// Poll for acknowledgement of FIN or a reliable reset.
    ///
    /// It can be called before the direction is ended. It is pending then, and
    /// the end that comes later, through whichever clone, wakes the task once
    /// it is acknowledged. Each handle keeps one waker for this wait; polling
    /// again replaces the earlier waker. The QUIC layer may wake the
    /// registered waker while borrowed. The waker must not reenter the stream
    /// end or the underlying connection.
    fn poll_committed(
        &mut self,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Result<CommittedEnd, Self::Error>>;
}

/// Which direction of stream creation a count or credit applies to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamDirection {
    /// Only the initiator sends.
    Unidirectional,
    /// Either endpoint sends.
    Bidirectional,
}

/// The cumulative stream count this endpoint permits the peer to open.
pub trait PeerStreamLimit: QuicLayer {
    /// Returns the advertised limit in this direction, at most 2^60.
    /// Stream ordinals start at zero and must be strictly below it.
    ///
    /// # Errors
    ///
    /// Returns the layer failure if the layer ended.
    fn peer_limit(&self, direction: StreamDirection) -> Result<VarInt, Self::Error>;
}

/// A snapshot or a cancellable wait, neither of which creates a stream.
pub trait StreamCredit: QuicLayer {
    /// A wait for an opening opportunity in one direction.
    type WaitForCredit<'a>: Future<Output = Result<(), Self::Error>>
    where
        Self: 'a;
    /// Whether the peer currently permits opening another stream.
    ///
    /// # Errors
    ///
    /// Returns the layer failure if the connection ended.
    fn can_open(&self, direction: StreamDirection) -> Result<bool, Self::Error>;
    /// Wait for credit without reserving it.
    fn wait_for_credit(&self, direction: StreamDirection) -> Self::WaitForCredit<'_>;
}

/// Keep the start of a sending direction reliable in every reset that the
/// transport chooses itself, such as its answer to a STOP_SENDING.
///
/// WebTransport needs it: the header of a data stream names the session, and
/// a reset must not lose it ([draft-ietf-webtrans-http3-17 §4.4]).
///
/// # Resets
///
/// Once the prefix is written, a STOP_SENDING, and letting go of every handle
/// of a direction that was not ended, reset it with the whole prefix as the
/// reliable size. A STOP_SENDING that arrives before is answered by the write
/// that completes the prefix, with the code of the first one. Until then the
/// direction stays open and takes writes as if it had not arrived. If that
/// write ends with the prefix, the reset gives nothing back that a write on
/// another stream waits for, and the write wakes no such task. If the direction
/// is finished before the prefix is complete, that succeeds, but the
/// implementation may answer the STOP_SENDING then, with a reset that keeps
/// nothing, instead of sending a FIN.
///
/// What the holder asks for is done as asked: [`reset`](ResetStream::reset)
/// keeps no prefix, and
/// [`reset_stream_at`](ResetStreamAt::reset_stream_at) the size it names.
///
/// # Writing the prefix
///
/// The transport keeps no byte of the prefix. Its writes are ordinary ones,
/// which take what fits and wait for more; the options of
/// [`PrefixOptions`](Self::PrefixOptions) are for them.
///
/// [draft-ietf-webtrans-http3-17 §4.4]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4.4
pub trait RequirePrefix {
    /// Options for the writes of the prefix. No other write inherits them.
    type PrefixOptions: Default + 'static;
    /// Why the transport cannot keep a prefix.
    type PrefixError: core::error::Error + 'static;

    /// Keeps the first `end` octets of the stream, whether they are written
    /// yet or not, from now on and for every handle. A second call keeps the
    /// longer prefix.
    ///
    /// # Errors
    ///
    /// The direction has ended, also by a STOP_SENDING that arrived before,
    /// or the transport cannot send a reliable reset. Nothing changes then.
    fn require_prefix(&mut self, end: VarInt) -> Result<(), Self::PrefixError>;
}

/// The options with which the layer `Y` writes the prefix of a stream.
pub type PrefixOptions<Y> = <<Y as QuicLayer>::SendStream as RequirePrefix>::PrefixOptions;

/// The layer capabilities used by WebTransport sessions, which share the ends
/// of data streams with the application as `R` requires
/// ([`ConnectionChoices::StreamShare`](crate::ConnectionChoices::StreamShare)).
///
/// The shared ends report the same errors and metadata as the ends they were
/// made of.
pub trait WtLayer<R>:
    DatagramLayer
    + ResetStreamAtLayer<
        ReceiveStream: IntoShared<
            R,
            Shared: ReceiveStream<
                Family: Read<Error = ReceiveError<Self>, Metadata = Metadata<Self>>,
            > + PeerFinalSize
                        + LargestReceivedOffset,
        >,
        SendStream: RequirePrefix
                        + IntoShared<
            R,
            Shared: SendStream<
                Family: Write<(), Error = SendError<Self>, Report = SendReport<Self>>
                            + Write<PrefixOptions<Self>>,
            > + PeerStopCode<SendError<Self>>
                        + Committed
                        + LocalFinalSize
                        + ResetStreamAt<ResetError = ResetError<Self>>,
        >,
    >
{
}

impl<Y, R> WtLayer<R> for Y where
    Y: DatagramLayer
        + ResetStreamAtLayer<
            ReceiveStream: IntoShared<
                R,
                Shared: ReceiveStream<
                    Family: Read<Error = ReceiveError<Y>, Metadata = Metadata<Y>>,
                > + PeerFinalSize
                            + LargestReceivedOffset,
            >,
            SendStream: RequirePrefix
                            + IntoShared<
                R,
                Shared: SendStream<
                    Family: Write<(), Error = SendError<Y>, Report = SendReport<Y>>
                                + Write<PrefixOptions<Y>>,
                > + PeerStopCode<SendError<Y>>
                            + Committed
                            + LocalFinalSize
                            + ResetStreamAt<ResetError = ResetError<Y>>,
            >,
        >
{
}
