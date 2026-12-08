//! A trailer section: RFC 9114 §4.1, §4.3.

use super::DecodeHeadError;
use super::section::{Lines, MessageKind, Section, read_section};
use bytes::{Bytes, BytesMut};
use iku_semantics::field::FieldSection;

/// Reads a trailer section from the payload of a HEADERS frame that follows
/// the content.
///
/// A trailer section has no pseudo-header field (§4.3) and, like any other
/// section, no connection-specific field (§4.2). `maximum_size` limits the
/// section as RFC 9114 §4.2.2 counts it, and the length of each literal in it.
pub(crate) fn decode_trailers(
    payload: Bytes,
    maximum_size: usize,
) -> Result<FieldSection, DecodeHeadError> {
    let Section { fields, .. } = read_section(payload, maximum_size, MessageKind::Trailers)?;
    Ok(fields)
}

/// Writes trailers as the payload of a HEADERS frame: the fields as they
/// are.
pub(crate) fn encode_trailers(fields: &FieldSection, output: &mut BytesMut) {
    let mut lines = Lines::new();
    lines.fields(fields);
    lines.write(output);
}

#[cfg(test)]
mod tests;
