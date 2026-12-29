//! What the shared ends of a stream tell of its final size ([RFC 9000 §4.5])
//! and of how far the peer's data reaches, without reading or writing. A
//! WebTransport session counts the bytes of its streams with it
//! ([draft-ietf-webtrans-http3-17 §5.4]).
//!
//! All sizes and offsets count from the start of the stream, with its header.
//!
//! [RFC 9000 §4.5]: https://www.rfc-editor.org/rfc/rfc9000.html#section-4.5
//! [draft-ietf-webtrans-http3-17 §5.4]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.4
use core::task::{Context, Poll};

use sakuya_var_int::VarInt;

#[cfg(doc)]
use super::AbortReading;

/// How the peer ended its sending direction.
///
/// For how the peer acknowledged the end of this endpoint's, see
/// [`CommittedEnd`](super::CommittedEnd).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerTermination {
    /// The peer finished the stream, and did not reset it.
    Fin {
        /// The final size of the stream.
        final_size: VarInt,
    },
    /// The peer reset the stream.
    Reset {
        /// The final size of the stream.
        final_size: VarInt,
        /// How many bytes from the start of the stream the peer still delivers:
        /// zero for a RESET_STREAM frame.
        reliable_size: VarInt,
    },
}

/// Wait for the end of a receiving direction and its final size, without
/// reading.
pub trait PeerFinalSize {
    /// How the layer ended.
    type Error: core::error::Error + 'static;

    /// Waits until the answer differs from `known`, the one the caller has, or
    /// `None` while it has none.
    ///
    /// The answer is there once a FIN or a reset arrived, whether or not the
    /// data before it did, and whether or not a read reported it
    /// ([`reading_ended`](AbortReading::reading_ended) does not change). It
    /// also comes after this endpoint asked the peer to stop, or gave up
    /// reading.
    ///
    /// The final size never changes. A reset can follow a FIN, and a later one
    /// can lower `reliable_size`. If the answer changed more than once in the
    /// meantime, only the latest is given.
    ///
    /// Each handle keeps one waker for this, apart from those of its reads and
    /// its other waits; a later call replaces it. The transport wakes tasks and
    /// drops replaced wakers outside all locks and connection borrows.
    ///
    /// # Errors
    ///
    /// The layer has ended. An answer other than `known` that was there before
    /// may be given instead.
    fn poll_final_size(
        &mut self,
        cx: &mut Context<'_>,
        known: Option<PeerTermination>,
    ) -> Poll<Result<PeerTermination, Self::Error>>;
}

/// Wait for the final size of a sending direction.
pub trait LocalFinalSize {
    /// How the layer ended.
    type Error: core::error::Error + 'static;

    /// Waits until the direction has ended, and its size changes no more.
    ///
    /// That is before the end is sent or acknowledged. It does not matter what
    /// ended the direction: a reset with which the transport answers a
    /// STOP_SENDING counts too. If bytes are still being written when another
    /// handle finishes the direction, and they go into the stream, the size
    /// comes after them.
    ///
    /// Each handle keeps one waker for this, apart from those of its writes and
    /// its other waits; a later call replaces it. The transport wakes tasks and
    /// drops replaced wakers outside all locks and connection borrows.
    ///
    /// # Errors
    ///
    /// The layer has ended. A size that was there before may be given instead.
    fn poll_final_size(&mut self, cx: &mut Context<'_>) -> Poll<Result<VarInt, Self::Error>>;
}

/// Ask how far the data of the peer reaches, without reading.
///
/// This is the largest received offset of the stream ([RFC 9000 §19.10]): the
/// highest end of the data that arrived, also when some before it is missing,
/// zero while nothing arrived, and the final size once that is known. It never
/// decreases, and reading does not change it. It goes on after this endpoint
/// asked the peer to stop, or gave up reading.
///
/// [RFC 9000 §19.10]: https://www.rfc-editor.org/rfc/rfc9000.html#section-19.10
pub trait LargestReceivedOffset {
    /// How the layer ended.
    type Error: core::error::Error + 'static;

    /// The largest received offset now. It keeps no waker, and leaves the one of
    /// a wait as it is.
    ///
    /// # Errors
    ///
    /// The layer has ended. The offset may be given instead.
    fn largest_received_offset(&self) -> Result<VarInt, Self::Error>;

    /// Waits until the largest received offset is beyond `offset`, and gives it.
    ///
    /// If the final size is known and not beyond `offset`, it waits until the
    /// layer ends.
    ///
    /// Each handle keeps one waker for this, apart from those of its reads and
    /// its other waits; a later call replaces it, and `offset` with it. The task
    /// may be woken before the offset is reached. The transport wakes tasks
    /// and drops replaced wakers outside all locks and connection borrows.
    ///
    /// # Errors
    ///
    /// The layer has ended. An offset beyond `offset` may be given instead.
    fn poll_received_beyond(
        &mut self,
        cx: &mut Context<'_>,
        offset: VarInt,
    ) -> Poll<Result<VarInt, Self::Error>>;
}
