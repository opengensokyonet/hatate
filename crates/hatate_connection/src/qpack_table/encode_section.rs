//! Dynamic QPACK field section encoding ([RFC 9204 §2.1], [RFC 9204 §4.5])
//! with zero-blocking references (`Required Insert Count == Base`, all dynamic
//! references strictly `< known_received`).
//!
//! [RFC 9204 §2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1
//! [RFC 9204 §4.5]: https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5

use alloc::vec::Vec;

use bytes::{Buf, Bytes};
use hatate_qpack::{
    field_line::{FieldLine, TableIndex},
    integer::{PrefixedField, PrefixedInt},
    section::{AbsoluteIndex, FieldSectionPayload, InsertCount, SectionPrefix},
    static_table,
    string_literal::StringLiteral,
};
use hatate_wire::frame::{Frame, Http3FrameType, NewFrameError};
use iku_semantics::field::{FieldIndexing, FieldLine as HttpFieldLine, FieldSection};
use nitori_bytes::AsBuf;

use super::{
    QpackTables,
    encoder::{EncoderStore, EncoderTable, SectionToken, shortest_literal},
    wire_eq,
};
use crate::{
    headers::{FlattenedField, Headers, flatten_pseudo},
    policy::{DynamicTablePolicy, ReferenceKind},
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

impl<P: DynamicTablePolicy, S: EncoderStore, D, E> QpackTables<P, S, D, E> {
    /// Encodes `headers` for `stream` into a HEADERS [`Frame`] using static and
    /// acknowledged dynamic table entries, emitting at most one insertion batch
    /// onto the encoder instruction stream for unblocked future sections. The
    /// section refers to no dynamic table entry when the encoder
    /// [may not reference](EncoderTable::may_reference) one, and otherwise to
    /// those the policy [agrees to](DynamicTablePolicy::should_reference).
    ///
    /// On [`Frame::new`] failure (`TooLong`), releases any retained entries
    /// without recording an outstanding section or pushing encoder instructions.
    pub(crate) fn encode_headers<N: AsBuf, V: AsBuf>(
        &mut self,
        stream: StreamId,
        headers: Headers<
            FieldSection<HttpFieldLine<N, V>>,
            impl Into<crate::protocol::WireRequest>,
        >,
    ) -> Result<(HeadersFrame, Option<SectionToken>), u64> {
        let allow_insert = self.encoder_instructions.can_insert();
        // Asked once: the section is recorded once, however many entries it
        // refers to.
        let may_reference = self.encoder.may_reference(stream);
        let mut insert_batch = Vec::new();
        let mut referenced = Vec::new();
        let pseudo = flatten_pseudo(headers.pseudo);
        let mut pending_lines = Vec::with_capacity(pseudo.len() + headers.fields.len());

        for field in pseudo {
            pending_lines.push(self.encode_field(
                field,
                may_reference,
                allow_insert,
                &mut insert_batch,
                &mut referenced,
            ));
        }
        for HttpFieldLine {
            name,
            value,
            indexing,
        } in headers.fields
        {
            pending_lines.push(self.encode_field(
                FlattenedField {
                    name: name.into_bytes(),
                    value: value.into_bytes(),
                    indexing,
                },
                may_reference,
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
        self.encoder_instructions.push_insertions(insert_batch);
        Ok((frame, token))
    }

    fn encode_field<N: AsBuf, V: AsBuf>(
        &mut self,
        field: FlattenedField<N, V>,
        may_reference: bool,
        allow_insert: bool,
        insert_batch: &mut Vec<Vec<u8>>,
        referenced: &mut Vec<AbsoluteIndex>,
    ) -> PendingLine {
        let FlattenedField {
            name,
            value,
            indexing,
        } = field;
        let (static_exact, static_name) = lookup_static(&name, &value);
        if indexing == FieldIndexing::Never {
            return self.encode_literal_name(
                true,
                static_name,
                &name,
                retain_bytes(&value),
                may_reference,
                referenced,
            );
        }
        if let Some(pos) = static_exact {
            return PendingLine::StaticIndexed(pos);
        }
        if may_reference
            && let Some(abs_idx) = self.encoder.choose_reference(
                ReferenceKind::Entry,
                &name,
                &value,
                !referenced.is_empty(),
            )
        {
            retain_once(&mut self.encoder, referenced, abs_idx);
            return PendingLine::DynamicIndexed(abs_idx);
        }
        // The table copied the name and the value it inserted; the literal
        // of this section is written from the input, like any other.
        if indexing == FieldIndexing::Allow
            && allow_insert
            && let Some(inserted) = self.encoder.try_insert(&name, &value, true)
        {
            insert_batch.push(inserted.instruction);
        }
        self.encode_literal_name(
            false,
            static_name,
            &name,
            retain_bytes(&value),
            may_reference,
            referenced,
        )
    }

    fn encode_literal_name(
        &mut self,
        never_index: bool,
        static_name: Option<usize>,
        name: &(impl AsBuf + ?Sized),
        value: Bytes,
        may_reference: bool,
        referenced: &mut Vec<AbsoluteIndex>,
    ) -> PendingLine {
        if let Some(pos) = static_name {
            return PendingLine::LiteralWithStaticName {
                never_index,
                pos,
                value,
            };
        }
        if may_reference
            && let Some(abs_idx) = self.encoder.choose_reference(
                ReferenceKind::Name,
                name,
                &value,
                !referenced.is_empty(),
            )
        {
            retain_once(&mut self.encoder, referenced, abs_idx);
            return PendingLine::LiteralWithDynamicName {
                never_index,
                abs_idx,
                value,
            };
        }
        PendingLine::LiteralWithLiteralName {
            never_index,
            name: retain_bytes(name),
            value,
        }
    }
}

// A pending literal can outlive both this iteration step and the source: it
// shares the input where that is one allocation, and the table, which copied
// what it inserted, holds nothing of it.
fn retain_bytes(data: &(impl AsBuf + ?Sized)) -> Bytes {
    let mut cursor = data.as_buf();
    cursor.copy_to_bytes(cursor.remaining())
}

fn retain_once<P, S: EncoderStore>(
    encoder: &mut EncoderTable<P, S>,
    referenced: &mut Vec<AbsoluteIndex>,
    abs_idx: AbsoluteIndex,
) {
    if !referenced.contains(&abs_idx) {
        encoder.retain_entry(abs_idx);
        referenced.push(abs_idx);
    }
}

fn lookup_static(
    name: &(impl AsBuf + ?Sized),
    value: &(impl AsBuf + ?Sized),
) -> (Option<usize>, Option<usize>) {
    let mut named = None;
    for (pos, (entry_name, entry_value)) in static_table::ENTRIES.iter().enumerate() {
        if !wire_eq(name, entry_name) {
            continue;
        }
        named.get_or_insert(pos);
        if wire_eq(value, entry_value) {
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
