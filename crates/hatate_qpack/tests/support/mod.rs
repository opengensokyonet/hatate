//! Constructors for literals whose lengths are known without waiting.
#![allow(dead_code)]
use bytes::Buf;
use hatate_qpack::{
    section::{
        DecodeSectionPrefixError, DynamicTable, PrefixError, SectionPrefix, SectionStatus,
        read_section,
    },
    string_literal::StringLiteral,
};
use nitori_call::{Operation, Receivers, RootOperation};
use nitori_codec::{
    KnownLen, Widen,
    host::{DecodeHostExt, DecodeOperation},
};
use nitori_io::SplitTo;

/// A raw literal with the shortest length prefix.
pub fn raw<S: KnownLen<Length: Widen<u128>>, H>(bytes: S) -> StringLiteral<S, H> {
    StringLiteral::raw(bytes).expect("a test literal has a length")
}

/// A Huffman literal with the shortest length prefix.
pub fn huffman<S, H: Buf + Clone>(decoded: H) -> StringLiteral<S, H> {
    StringLiteral::huffman(decoded).expect("a test literal has a length")
}

/// A field section in memory, read as a whole section is: its prefix first,
/// which `wire` loses, then the section after it.
///
/// # Panics
///
/// If the prefix cannot be read from `wire`, which is a failure of the
/// source's bytes, not of the prefix's value.
pub fn read_whole<'t, S, H, T: DynamicTable>(
    mut wire: S,
    table: &'t T,
    max_literal_len: usize,
    max_section_size: usize,
) -> Result<SectionStatus<'t, S, H, T>, PrefixError>
where
    S: Buf + SplitTo + DecodeHostExt + Unpin,
    S::Receivers: Receivers,
    DecodeOperation<SectionPrefix>: RootOperation<S::Receivers>
        + Operation<S::Receivers, Output = Result<SectionPrefix, DecodeSectionPrefixError<!>>>,
{
    let prefix = wire
        .sync_decode_unpin::<SectionPrefix>()
        .expect("the prefix is whole in memory");
    read_section(prefix, wire, table, max_literal_len, max_section_size)
}
