//! Builders of field sections for the tests of this module.

use alloc::vec::Vec;
use bytes::{Bytes, BytesMut};
use hatate_qpack::field_line::FieldLine;
use hatate_qpack::static_section::{SectionPrefix, write_static_section};
use hatate_qpack::string_literal::StringLiteral;
use iku_semantics::field::{FieldName, FieldSection, FieldValue};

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
    write_static_section(
        &mut output,
        &SectionPrefix::default(),
        lines.collect::<Vec<_>>(),
    )
    .unwrap();
    output.freeze()
}

/// A field section of valid fields.
pub(super) fn fields(lines: &[(&'static str, &'static str)]) -> FieldSection {
    lines
        .iter()
        .map(|&(name, value)| {
            (
                FieldName::from_static(name).unwrap(),
                FieldValue::from_static(value).unwrap(),
            )
        })
        .collect()
}
