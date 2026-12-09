//! Reading and writing the field sections of message heads, for tests that
//! feed the readers arbitrary octets.
//!
//! The reading is the order in which the reader of a request stream reads a
//! HEADERS frame: the prefix of the section first, then the lines of the kind
//! of section that the stream waits for, and the result as the [`Headers`]
//! that the reader hands out. The writing is the path that the writer of a
//! request stream takes to write the payload of a HEADERS frame.

use crate::head::{
    DecodeHeadError, Decoded, decode_request_head_after_prefix, decode_response_head_after_prefix,
    decode_trailers_after_prefix,
};
use crate::headers::{request_headers, response_headers, trailer_headers};
use crate::{Headers, HeadersKind};
use bytes::{Bytes, BytesMut};
use hatate_qpack::section::{DynamicTable, SectionPrefix};
use nitori_codec::host::DecodeHostExt as _;

/// How a field section failed to be read as headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadersFailure {
    /// The prefix of the section is not valid for the table.
    Prefix,
    /// A field line cannot be read.
    FieldLine,
    /// A field line refers to a dynamic table entry that the section may not
    /// use.
    InvalidReference,
    /// The section is larger than the limit.
    TooLarge,
}

/// The result of reading a field section against a table.
#[expect(
    clippy::large_enum_variant,
    reason = "a value for a test, which is not worth an allocation"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeadersOutcome {
    /// The section was read.
    Ready {
        /// What the section is.
        headers: Headers,
        /// The Required Insert Count of the section.
        required_insert_count: u64,
    },
    /// The table has fewer insertions than the section requires.
    Blocked {
        /// The insertions the section requires.
        required_insert_count: u64,
    },
    /// The section was read, and its lines are not a message of this kind.
    Malformed {
        /// The Required Insert Count of the section.
        required_insert_count: u64,
    },
    /// The section cannot be read as a head of this kind.
    Failed(HeadersFailure),
}

impl From<&DecodeHeadError> for HeadersFailure {
    fn from(error: &DecodeHeadError) -> Self {
        match error {
            DecodeHeadError::PrefixRead { .. } | DecodeHeadError::Prefix { .. } => Self::Prefix,
            DecodeHeadError::FieldLine { .. } => Self::FieldLine,
            DecodeHeadError::InvalidReference { .. } => Self::InvalidReference,
            DecodeHeadError::TooLarge => Self::TooLarge,
        }
    }
}

fn outcome<T>(
    decoded: Result<Decoded<T>, DecodeHeadError>,
    wrap: impl FnOnce(T) -> Headers,
) -> HeadersOutcome {
    match decoded {
        Ok(Decoded::Ready {
            value,
            required_insert_count,
        }) => HeadersOutcome::Ready {
            headers: wrap(value),
            required_insert_count,
        },
        Ok(Decoded::Malformed {
            required_insert_count,
            ..
        }) => HeadersOutcome::Malformed {
            required_insert_count,
        },
        Ok(Decoded::Blocked {
            required_insert_count,
        }) => HeadersOutcome::Blocked {
            required_insert_count,
        },
        Err(error) => HeadersOutcome::Failed(HeadersFailure::from(&error)),
    }
}

/// Reads `payload`, the payload of a HEADERS frame, as a field section of
/// `kind` against `table`, with a section size of at most `maximum_size`.
///
/// This is the order of the reader of a request stream: the prefix of the
/// section, then its lines as the head of a request, the head of a response
/// or trailers, and the result as the [`Headers`] that the reader hands out.
pub fn decode_headers(
    kind: HeadersKind,
    mut payload: Bytes,
    maximum_size: usize,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> HeadersOutcome {
    let Ok(prefix) = payload.sync_decode_unpin::<SectionPrefix>() else {
        return HeadersOutcome::Failed(HeadersFailure::Prefix);
    };
    match kind {
        HeadersKind::Request => outcome(
            decode_request_head_after_prefix(prefix, payload, maximum_size, table),
            request_headers,
        ),
        HeadersKind::Response => outcome(
            decode_response_head_after_prefix(prefix, payload, maximum_size, table),
            response_headers,
        ),
        HeadersKind::Trailers => outcome(
            decode_trailers_after_prefix(prefix, payload, maximum_size, table),
            trailer_headers,
        ),
    }
}

/// Writes `headers` as the payload of a HEADERS frame: the path that the
/// writer of a request stream takes, after its checks, to write the frame. It
/// is the static mode, with a zero prefix.
pub fn encode_headers(headers: &Headers, output: &mut BytesMut) {
    crate::headers::encode_headers(headers, output);
}
