//! The head of a response: RFC 9114 §4.3.2.

use super::section::{Lines, MessageKind, PseudoHeaders, Section, read_section};
use super::{
    DecodeHeadError, Decoded, InvalidContentLengthSnafu, InvalidStatusSnafu, MalformedError,
    MalformedSnafu, MissingStatusSnafu,
};
use bytes::{Bytes, BytesMut};
use hatate_qpack::section::DynamicTable;
use iku_semantics::content_length::ContentLength;
use iku_semantics::field::FieldSection;
use iku_semantics::head::ResponseHead;
use iku_semantics::status::StatusCode;
use snafu::{OptionExt, ResultExt};

/// Reads the head of a response, final or interim, from the payload of a
/// HEADERS frame, against the dynamic table `table`.
///
/// `maximum_size` limits the section as RFC 9114 §4.2.2 counts it, and the
/// length of each literal in it.
pub(crate) fn decode_response_head(
    payload: Bytes,
    maximum_size: usize,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> Result<Decoded<ResponseHead>, DecodeHeadError> {
    read_section(payload, maximum_size, MessageKind::Response, table)?.and_then(
        |Section { pseudo, fields }| response_head(pseudo, fields).context(MalformedSnafu),
    )
}

fn response_head(
    pseudo: PseudoHeaders,
    fields: FieldSection,
) -> Result<ResponseHead, MalformedError> {
    ContentLength::from_fields(&fields).context(InvalidContentLengthSnafu)?;
    let status = pseudo.status.context(MissingStatusSnafu)?;
    let status = StatusCode::parse(&status).context(InvalidStatusSnafu)?;
    Ok(ResponseHead::new(status, fields))
}

/// Writes the head of a response as the payload of a HEADERS frame: `:status`,
/// then the fields as they are, which are the fields that the head has (the
/// sender removes the connection-specific fields first, as for a request).
pub(crate) fn encode_response_head(head: &ResponseHead, output: &mut BytesMut) {
    let status = head.status().to_ascii_digits();
    let mut lines = Lines::new();
    lines.pseudo(b":status", &status);
    lines.fields(head.fields());
    lines.write(output);
}

#[cfg(test)]
mod tests;
