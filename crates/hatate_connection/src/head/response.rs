//! The head of a response: RFC 9114 §4.3.2.

#[cfg(any(test, feature = "test-support"))]
use super::section::Lines;
use super::section::{MessageKind, PseudoFields, Section, read_section_after_prefix};
use super::{
    DecodeHeadError, Decoded, InvalidStatusSnafu, MalformedMessageError, MissingStatusSnafu,
    check_content_length,
};
use bytes::Bytes;
#[cfg(any(test, feature = "test-support"))]
use bytes::BytesMut;
use hatate_qpack::section::{DynamicTable, SectionPrefix};
use iku_semantics::field::FieldSection;
use iku_semantics::head::ResponseHead;
use iku_semantics::status::StatusCode;
use snafu::{OptionExt, ResultExt};

/// Reads the head of a response, final or interim, from the payload of a
/// HEADERS frame, against the dynamic table `table`.
///
/// `maximum_size` limits the section as RFC 9114 §4.2.2 counts it, and the
/// length of each literal in it.
#[cfg(test)]
pub(crate) fn decode_response_head(
    mut payload: Bytes,
    maximum_size: usize,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> Result<Decoded<ResponseHead>, DecodeHeadError> {
    let prefix = super::section::read_prefix(&mut payload)?;
    decode_response_head_after_prefix(prefix, payload, maximum_size, table)
}

/// As [`decode_response_head`], for a section whose `prefix` was read
/// already: `lines` is what follows it in the payload.
pub(crate) fn decode_response_head_after_prefix(
    prefix: SectionPrefix,
    lines: Bytes,
    maximum_size: usize,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> Result<Decoded<ResponseHead>, DecodeHeadError> {
    Ok(
        read_section_after_prefix(prefix, lines, maximum_size, MessageKind::Response, table)?
            .try_map(|Section { pseudo, fields }| response_head(pseudo, fields)),
    )
}

fn response_head(
    pseudo: PseudoFields,
    fields: FieldSection,
) -> Result<ResponseHead, MalformedMessageError> {
    check_content_length(&fields)?;
    let status = pseudo.status.context(MissingStatusSnafu)?;
    let status = StatusCode::parse(&status).context(InvalidStatusSnafu)?;
    Ok(ResponseHead::new(status, fields))
}

/// Writes the head of a response as the payload of a HEADERS frame: `:status`,
/// then the fields as they are, which are the fields that the head has (the
/// sender removes the connection-specific fields first, as for a request).
#[cfg(test)]
pub(crate) fn encode_response_head(head: &ResponseHead, output: &mut BytesMut) {
    encode_response_headers(head.status(), head.fields(), output);
}

/// Writes the head that the status and the fields make, as
/// [`encode_response_head`] does.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn encode_response_headers(
    status: StatusCode,
    fields: &FieldSection,
    output: &mut BytesMut,
) {
    let status = status.to_ascii_digits();
    let mut lines = Lines::new();
    lines.pseudo(b":status", &status);
    lines.fields(fields);
    lines.write(output);
}

#[cfg(test)]
mod tests;
