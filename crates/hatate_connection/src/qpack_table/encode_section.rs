//! Dynamic QPACK field section encoding ([RFC 9204 §2.1], [RFC 9204 §4.5])
//! with zero-blocking references (`Required Insert Count == Base`, all dynamic
//! references strictly `< known_received`).
//!
//! [RFC 9204 §2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1
//! [RFC 9204 §4.5]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5

use alloc::vec::Vec;

use bytes::Bytes;
use hatate_qpack::{
    field_line::{FieldLine, TableIndex},
    integer::{PrefixedField, PrefixedInt},
    section::{AbsoluteIndex, FieldSectionPayload, InsertCount, SectionPrefix},
    static_table,
    string_literal::StringLiteral,
};
use hatate_wire::frame::{Frame, Http3FrameType, NewFrameError};
use iku_semantics::field::FieldIndexing;

use super::{
    QpackTables,
    encoder::{EncoderTable, SectionToken, shortest_literal},
};
use crate::{
    headers::{FlattenedField, Headers, flatten_headers},
    policy::DynamicTablePolicy,
    quic::StreamId,
};

/// An HTTP/3 `HEADERS` frame wrapping a prepared [`FieldSectionPayload`].
pub(crate) type HeadersFrame = Frame<Http3FrameType, FieldSectionPayload<Bytes, Bytes>>;

/// Intermediate field representation before `Base` (`Required Insert Count`) is
/// finalized for the section.
enum PendingLine {
    StaticIndexed(usize),
    DynamicIndexed(AbsoluteIndex),
    LiteralWithStaticName {
        never_index: bool,
        pos: usize,
        value: Bytes,
    },
    LiteralWithDynamicName {
        never_index: bool,
        abs_idx: AbsoluteIndex,
        value: Bytes,
    },
    LiteralWithLiteralName {
        never_index: bool,
        name: Bytes,
        value: Bytes,
    },
}

impl PendingLine {
    fn into_field_line(self, base: InsertCount) -> FieldLine<Bytes, Bytes> {
        match self {
            Self::StaticIndexed(pos) => FieldLine::Indexed {
                index: static_index(pos),
            },
            Self::DynamicIndexed(abs_idx) => FieldLine::Indexed {
                index: relative_index(base, abs_idx),
            },
            Self::LiteralWithStaticName {
                never_index,
                pos,
                value,
            } => FieldLine::LiteralWithNameReference {
                never_index,
                name: static_index(pos),
                value: literal::<7>(value),
            },
            Self::LiteralWithDynamicName {
                never_index,
                abs_idx,
                value,
            } => FieldLine::LiteralWithNameReference {
                never_index,
                name: relative_index(base, abs_idx),
                value: literal::<7>(value),
            },
            Self::LiteralWithLiteralName {
                never_index,
                name,
                value,
            } => FieldLine::LiteralWithLiteralName {
                never_index,
                name: literal::<3>(name),
                value: literal::<7>(value),
            },
        }
    }
}

impl<P: DynamicTablePolicy> QpackTables<P> {
    /// Encodes `headers` for `stream` into a HEADERS [`Frame`] using static and
    /// acknowledged dynamic table entries, emitting at most one insertion batch
    /// onto the encoder instruction stream for unblocked future sections.
    ///
    /// On [`Frame::new`] failure (`TooLong`), releases any retained entries
    /// without recording an outstanding section or pushing encoder instructions.
    pub(crate) fn encode_headers(
        &mut self,
        stream: StreamId,
        headers: &Headers,
    ) -> Result<(HeadersFrame, Option<SectionToken>), u64> {
        let allow_insert = self.encoder_instructions.can_insert();
        let mut insert_batch = Vec::new();
        let mut referenced = Vec::new();
        let entries = flatten_headers(headers);
        let mut pending_lines = Vec::with_capacity(entries.len());

        for field in entries {
            pending_lines.push(self.encode_field(
                field,
                allow_insert,
                &mut insert_batch,
                &mut referenced,
            ));
        }

        let (prefix, required_insert_count, base) = if referenced.is_empty() {
            (
                SectionPrefix::default(),
                InsertCount::ZERO,
                InsertCount::ZERO,
            )
        } else {
            let max_ref = referenced
                .iter()
                .copied()
                .max()
                .expect("referenced is non-empty");
            let required_insert_count =
                InsertCount::after(max_ref).expect("referenced entry came from inserted");
            let base = required_insert_count;
            let peer_max = self
                .encoder
                .peer_max_capacity()
                .expect("referencing dynamic entries requires peer SETTINGS");
            // invariant: referencing an acknowledged dynamic entry implies
            // `known_received > 0`, which implies negotiated capacity >= 32
            // and `peer_max >= 32`.
            let prefix = SectionPrefix::encode(required_insert_count, base, peer_max)
                .expect("referencing dynamic entries requires peer_max >= 32");
            (prefix, required_insert_count, base)
        };

        let lines = pending_lines
            .into_iter()
            .map(|pending| pending.into_field_line(base));
        let payload = FieldSectionPayload::new(prefix, lines).expect("all encoded lines are valid");
        let frame = match Frame::new(Http3FrameType::Headers, payload) {
            Ok(frame) => frame,
            Err(NewFrameError::Length { source }) => match source {},
            Err(NewFrameError::TooLong { length }) => {
                for abs_idx in referenced {
                    self.encoder.release_entry(abs_idx);
                }
                return Err(length);
            }
            // invariant: HEADERS is a type of HTTP/3, not of HTTP/2.
            Err(NewFrameError::Http2Type { .. }) => {
                unreachable!("HEADERS is not a frame type of HTTP/2")
            }
        };
        let token = self
            .encoder
            .record_outstanding(stream, required_insert_count, referenced);
        if !insert_batch.is_empty() {
            self.encoder_instructions.push_batch(insert_batch);
        }
        Ok((frame, token))
    }

    fn encode_field(
        &mut self,
        field: FlattenedField,
        allow_insert: bool,
        insert_batch: &mut Vec<u8>,
        referenced: &mut Vec<AbsoluteIndex>,
    ) -> PendingLine {
        let FlattenedField {
            name,
            value,
            indexing,
        } = field;
        let (static_exact, static_name) = lookup_static(&name, &value);
        if indexing == FieldIndexing::Never {
            return self.encode_literal_name(true, static_name, name, value, referenced);
        }
        if let Some(pos) = static_exact {
            return PendingLine::StaticIndexed(pos);
        }
        if let Some(abs_idx) = self.encoder.find_known_exact(&name, &value) {
            retain_once(&mut self.encoder, referenced, abs_idx);
            return PendingLine::DynamicIndexed(abs_idx);
        }
        if indexing == FieldIndexing::Allow
            && allow_insert
            && let Some(octets) = self.encoder.try_insert(&name, &value, true)
        {
            insert_batch.extend_from_slice(&octets);
        }
        self.encode_literal_name(false, static_name, name, value, referenced)
    }

    fn encode_literal_name(
        &mut self,
        never_index: bool,
        static_name: Option<usize>,
        name: Bytes,
        value: Bytes,
        referenced: &mut Vec<AbsoluteIndex>,
    ) -> PendingLine {
        if let Some(pos) = static_name {
            return PendingLine::LiteralWithStaticName {
                never_index,
                pos,
                value,
            };
        }
        if let Some(abs_idx) = self.encoder.find_known_name(&name) {
            retain_once(&mut self.encoder, referenced, abs_idx);
            return PendingLine::LiteralWithDynamicName {
                never_index,
                abs_idx,
                value,
            };
        }
        PendingLine::LiteralWithLiteralName {
            never_index,
            name,
            value,
        }
    }
}

fn retain_once<P>(
    encoder: &mut EncoderTable<P>,
    referenced: &mut Vec<AbsoluteIndex>,
    abs_idx: AbsoluteIndex,
) {
    if !referenced.contains(&abs_idx) {
        encoder.retain_entry(abs_idx);
        referenced.push(abs_idx);
    }
}

fn lookup_static(name: &[u8], value: &[u8]) -> (Option<usize>, Option<usize>) {
    let mut named = None;
    for (pos, (entry_name, entry_value)) in static_table::ENTRIES.iter().enumerate() {
        if *entry_name != name {
            continue;
        }
        named.get_or_insert(pos);
        if *entry_value == value {
            return (Some(pos), named);
        }
    }
    (None, named)
}

fn static_index(position: usize) -> TableIndex {
    let index =
        static_table::Index::try_from(position as u64).expect("the position is in the table");
    TableIndex::Static {
        index: PrefixedField::shortest(index),
    }
}

fn relative_index(base: InsertCount, abs_idx: AbsoluteIndex) -> TableIndex {
    // invariant: `base` equals `max_ref + 1` and `abs_idx <= max_ref`.
    let rel = base.get() - 1 - abs_idx.get();
    TableIndex::Relative {
        index: PrefixedField::shortest(PrefixedInt::from(rel)),
    }
}

fn literal<const N: u8>(octets: Bytes) -> StringLiteral<Bytes, Bytes> {
    shortest_literal::<N, _>(octets).expect("a Bytes slice fits u64")
}

#[cfg(test)]
mod tests;
