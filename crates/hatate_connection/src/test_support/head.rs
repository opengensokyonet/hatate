//! Reading and writing the field sections of message heads, for tests that
//! feed the readers arbitrary octets.

use crate::head::{
    DecodeHeadError, Decoded, decode_request_head, decode_response_head, decode_trailers,
    encode_request_head, encode_response_head, encode_trailers,
};
use bytes::{Bytes, BytesMut};
use hatate_qpack::section::DynamicTable;
use iku_semantics::field::FieldSection;
use iku_semantics::head::{RequestHead, ResponseHead};

/// What a field section is the head or the trailers of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadKind {
    /// The head of a request.
    Request,
    /// The head of a response.
    Response,
    /// A trailer section.
    Trailers,
}

/// A message head or trailer section that was read, or is to be written.
#[expect(
    clippy::large_enum_variant,
    reason = "a value for a test, which is not worth an allocation"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MessageHead {
    /// The head of a request.
    Request(RequestHead),
    /// The head of a response.
    Response(ResponseHead),
    /// A trailer section.
    Trailers(FieldSection),
}

/// How a field section failed to be read as a head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadFailure {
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
pub enum HeadOutcome {
    /// The section was read.
    Ready {
        /// What the section is.
        head: MessageHead,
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
    Failed(HeadFailure),
}

impl From<&DecodeHeadError> for HeadFailure {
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
    wrap: impl FnOnce(T) -> MessageHead,
) -> HeadOutcome {
    match decoded {
        Ok(Decoded::Ready {
            value,
            required_insert_count,
        }) => HeadOutcome::Ready {
            head: wrap(value),
            required_insert_count,
        },
        Ok(Decoded::Malformed {
            required_insert_count,
            ..
        }) => HeadOutcome::Malformed {
            required_insert_count,
        },
        Ok(Decoded::Blocked {
            required_insert_count,
        }) => HeadOutcome::Blocked {
            required_insert_count,
        },
        Err(error) => HeadOutcome::Failed(HeadFailure::from(&error)),
    }
}

/// Reads `payload`, the payload of a HEADERS frame, as a field section of
/// `kind` against `table`, with a section size of at most `maximum_size`.
pub fn decode_head(
    kind: HeadKind,
    payload: Bytes,
    maximum_size: usize,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> HeadOutcome {
    match kind {
        HeadKind::Request => outcome(
            decode_request_head(payload, maximum_size, table),
            MessageHead::Request,
        ),
        HeadKind::Response => outcome(
            decode_response_head(payload, maximum_size, table),
            MessageHead::Response,
        ),
        HeadKind::Trailers => outcome(
            decode_trailers(payload, maximum_size, table),
            MessageHead::Trailers,
        ),
    }
}

/// Writes `head` as the payload of a HEADERS frame, as this endpoint sends
/// it: in the static mode, with a zero prefix.
pub fn encode_head(head: &MessageHead, output: &mut BytesMut) {
    match head {
        MessageHead::Request(head) => encode_request_head(head, output),
        MessageHead::Response(head) => encode_response_head(head, output),
        MessageHead::Trailers(fields) => encode_trailers(fields, output),
    }
}
