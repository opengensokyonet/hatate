//! Builders of field sections for the tests of this module.

use alloc::vec::Vec;
use bytes::{Bytes, BytesMut};
use hatate_qpack::field_line::FieldLine;
use hatate_qpack::section::{EmptyTable, FieldSectionPayload, SectionPrefix};
use hatate_qpack::string_literal::StringLiteral;
use iku_semantics::field::{FieldLine as HttpFieldLine, FieldName, FieldSection, FieldValue};
use iku_semantics::head::{RequestHead, ResponseHead};
use nitori_codec::host::EncodeHostExt as _;

use super::{DecodeHeadError, Decoded, MalformedMessageError};

/// A field section whose lines are literals with a literal name, written as
/// given: the names can be anything, as can the order of the lines.
pub(crate) fn section(lines: &[(&str, &str)]) -> Bytes {
    let lines = lines
        .iter()
        .map(|&(name, value)| -> FieldLine<&[u8], &[u8]> {
            FieldLine::LiteralWithLiteralName {
                never_index: false,
                name: StringLiteral::raw(name.as_bytes()).unwrap(),
                value: StringLiteral::raw(value.as_bytes()).unwrap(),
            }
        });
    let mut output = BytesMut::new();
    let payload =
        FieldSectionPayload::new(SectionPrefix::default(), lines.collect::<Vec<_>>()).unwrap();
    output.sync_encode_unpin(payload).unwrap();
    output.freeze()
}

/// A field section of valid fields.
pub(super) fn fields(lines: &[(&'static str, &'static str)]) -> FieldSection {
    lines
        .iter()
        .map(|&(name, value)| {
            HttpFieldLine::with_default_indexing(
                FieldName::from_static(name).unwrap(),
                FieldValue::from_static(value).unwrap(),
            )
        })
        .collect()
}

/// Why a section that was read against a table that has no entry is not a
/// value.
#[derive(Debug)]
pub(crate) enum StaticError {
    /// QPACK cannot read the section, or it is over the limit.
    Head(DecodeHeadError),
    /// The section was read, and its message is malformed.
    Malformed(MalformedMessageError),
}

impl StaticError {
    /// The failure of the section itself; panics for a malformed message.
    pub(crate) fn into_head(self) -> DecodeHeadError {
        match self {
            Self::Head(error) => error,
            Self::Malformed(error) => panic!("expected a failure of the section, got {error:?}"),
        }
    }
}

/// The value of a section that was read against a table that has no entry,
/// which is never blocked and requires no insertion.
fn static_section<T>(decoded: Result<Decoded<T>, DecodeHeadError>) -> Result<T, StaticError> {
    match decoded.map_err(StaticError::Head)? {
        Decoded::Ready {
            value,
            required_insert_count: 0,
        } => Ok(value),
        Decoded::Malformed {
            source,
            required_insert_count: 0,
        } => Err(StaticError::Malformed(source)),
        _ => panic!("a section against an empty table is blocked or requires insertions"),
    }
}

/// [`super::decode_request_head`] against the empty table.
pub(crate) fn decode_request_head(
    payload: Bytes,
    maximum_size: usize,
) -> Result<RequestHead, StaticError> {
    static_section(super::decode_request_head(
        payload,
        maximum_size,
        &EmptyTable,
    ))
    .map(|received| received.head)
}

/// [`super::decode_response_head`] against the empty table.
pub(crate) fn decode_response_head(
    payload: Bytes,
    maximum_size: usize,
) -> Result<ResponseHead, StaticError> {
    static_section(super::decode_response_head(
        payload,
        maximum_size,
        &EmptyTable,
    ))
}

/// [`super::decode_trailers`] against the empty table.
pub(crate) fn decode_trailers(
    payload: Bytes,
    maximum_size: usize,
) -> Result<FieldSection, StaticError> {
    static_section(super::decode_trailers(payload, maximum_size, &EmptyTable))
}
