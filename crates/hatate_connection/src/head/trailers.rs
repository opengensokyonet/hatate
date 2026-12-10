//! A trailer section: RFC 9114 §4.1, §4.3.

#[cfg(any(test, feature = "test-support"))]
use super::section::Lines;
use super::section::{MessageKind, Section, read_section_after_prefix};
use super::{DecodeHeadError, Decoded};
use bytes::Bytes;
#[cfg(any(test, feature = "test-support"))]
use bytes::BytesMut;
use hatate_qpack::section::{DynamicTable, SectionPrefix};
use iku_semantics::field::FieldSection;

/// Reads a trailer section from the payload of a HEADERS frame that follows
/// the content, against the dynamic table `table`.
///
/// A trailer section has no pseudo-header field (§4.3) and, like any other
/// section, no connection-specific field (§4.2). `maximum_size` limits the
/// section as RFC 9114 §4.2.2 counts it, and the length of each literal in it.
#[cfg(test)]
pub(crate) fn decode_trailers(
    mut payload: Bytes,
    maximum_size: usize,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> Result<Decoded<FieldSection>, DecodeHeadError> {
    let prefix = super::section::read_prefix(&mut payload)?;
    decode_trailers_after_prefix(prefix, payload, maximum_size, table)
}

/// As [`decode_trailers`], for a section whose `prefix` was read already:
/// `lines` is what follows it in the payload.
pub(crate) fn decode_trailers_after_prefix(
    prefix: SectionPrefix,
    lines: Bytes,
    maximum_size: usize,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> Result<Decoded<FieldSection>, DecodeHeadError> {
    Ok(
        read_section_after_prefix(prefix, lines, maximum_size, MessageKind::Trailers, table)?
            .try_map(|Section { fields, .. }| Ok(fields)),
    )
}

/// Writes trailers as the payload of a HEADERS frame: the fields as they
/// are.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn encode_trailers(fields: &FieldSection, output: &mut BytesMut) {
    let mut lines = Lines::new();
    lines.fields(fields);
    lines.write(output);
}

#[cfg(test)]
mod tests;
