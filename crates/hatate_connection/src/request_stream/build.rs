//! What builds the head or the trailers of a message that is read.
use iku_semantics::field::{FieldLine, FieldSection, WithIndexing};
use iku_uri::Authority;

use crate::{Headers, PseudoHeaders};

/// Builds one received head or trailer section from its typed pseudo-headers
/// and its ordinary field lines. A builder can choose a different storage
/// layout from the one exposed by its output. Calls run synchronously while
/// the reader borrows the connection for QPACK decoding. They must not
/// reenter the same connection. A later protocol error discards the builder.
pub trait BuildHeaders<N: nitori_bytes::AsBuf = bytes::Bytes, V: nitori_bytes::AsBuf = bytes::Bytes>:
    Sized
{
    /// Storage selected independently for each pseudo-header.
    type Storage: crate::protocol::Storage = iku_pseudo_headers::Uniform<bytes::Bytes>;
    /// The request forms selected by the connection and this storage.
    type Request = crate::RequestPseudoHeaders;
    /// Input to [`begin`](Self::begin). The reader converts a
    /// [`ReceivedStart`](crate::ReceivedStart) with borrowed frame metadata
    /// into this type using [`From`]. By default only the pseudo-headers
    /// are kept.
    type Start = PseudoHeaders<Self::Request>;
    /// Input to [`push`](Self::push). The reader converts each
    /// [`ReceivedFieldLine`](crate::ReceivedFieldLine) using [`From`].
    /// The default keeps the HTTP field and indexing policy.
    type Line = FieldLine<N, V>;
    /// The completed head or trailers.
    type Output;
    /// A local failure to represent a valid HTTP message.
    type Error;

    /// Starts a new section, including one with no ordinary fields.
    ///
    /// # Errors
    ///
    /// Returns the local error if the builder cannot accept this form.
    fn begin(start: Self::Start) -> Result<Self, Self::Error>;

    /// Takes one ordinary field line in section order, with its policy.
    ///
    /// # Errors
    ///
    /// Returns the local error if the builder cannot store the line.
    fn push(&mut self, field: Self::Line) -> Result<(), Self::Error>;

    /// Completes the section after the last ordinary field line. A request
    /// with no explicit authority can use the checked Host value and its
    /// indexing policy. The fallback is absent for responses and trailers.
    ///
    /// # Errors
    ///
    /// Returns the local error if the builder cannot produce the head.
    fn finish(
        self,
        fallback: Option<WithIndexing<Authority<crate::protocol::AuthorityData<Self::Storage>>>>,
    ) -> Result<Self::Output, Self::Error>;
}

impl<R> BuildHeaders for Headers<FieldSection, R> {
    type Request = R;
    type Output = Self;
    type Error = !;

    fn begin(pseudo: PseudoHeaders<R>) -> Result<Self, !> {
        Ok(Self {
            pseudo,
            fields: FieldSection::new(),
        })
    }

    fn push(&mut self, field: FieldLine) -> Result<(), !> {
        self.fields.append(field);
        Ok(())
    }

    fn finish(self, _fallback: Option<WithIndexing<Authority>>) -> Result<Self, !> {
        Ok(self)
    }
}
