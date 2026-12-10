//! What the head of a request, the head of a response and a trailer section
//! share: the field lines of a field section, with the pseudo-header fields
//! kept apart from the fields.

use super::{
    ConnectionSpecificFieldSnafu, DecodeHeadError, Decoded, DuplicatePseudoHeaderSnafu,
    InvalidFieldNameSnafu, InvalidFieldValueSnafu, MalformedMessageError, PrefixSnafu,
    PseudoHeaderAfterFieldSnafu, PseudoHeaderInTrailersSnafu, RequestPseudoHeaderInResponseSnafu,
    ResponsePseudoHeaderInRequestSnafu, UnknownPseudoHeaderSnafu, UppercaseFieldNameSnafu,
};
use alloc::vec::Vec;
use bytes::Bytes;
#[cfg(any(test, feature = "test-support"))]
use bytes::BytesMut;
use hatate_qpack::field_line::FieldLine;
use hatate_qpack::section::{
    DynamicTable, Field, FieldBytes, ReadError, SectionPrefix, SectionStatus,
    read_section as read_qpack_section,
};
#[cfg(any(test, feature = "test-support"))]
use hatate_qpack::{
    field_line::TableIndex,
    integer::PrefixedField,
    section::FieldSectionPayload,
    static_table::{ENTRIES, Index},
    string_literal::StringLiteral,
};
use iku_semantics::connection::is_connection_specific;
use iku_semantics::field::{
    FieldIndexing, FieldLine as HttpFieldLine, FieldName, FieldSection, FieldValue,
};
use snafu::ResultExt;

/// What a field section is the head or the trailers of, which decides the
/// pseudo-header fields and the fields that it can have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MessageKind {
    /// A request head: the pseudo-header fields of a request, and TE with
    /// `trailers`.
    Request,
    /// A response head: `:status`.
    Response,
    /// Trailers: no pseudo-header field.
    Trailers,
}

/// The pseudo-header fields that HTTP/3 defines (RFC 9114 §4.3, RFC 9220
/// §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Pseudo {
    Method,
    Scheme,
    Authority,
    Path,
    Protocol,
    Status,
}

impl Pseudo {
    fn of(name: &[u8]) -> Option<Self> {
        Some(match name {
            b":method" => Self::Method,
            b":scheme" => Self::Scheme,
            b":authority" => Self::Authority,
            b":path" => Self::Path,
            b":protocol" => Self::Protocol,
            b":status" => Self::Status,
            _ => return None,
        })
    }

    fn is_for_request(self) -> bool {
        self != Self::Status
    }
}

/// The values of the pseudo-header fields of a section, as the octets of the
/// lines, not yet checked as the values that they are.
#[derive(Debug, Default)]
pub(super) struct PseudoFields {
    pub(super) method: Option<Bytes>,
    pub(super) scheme: Option<Bytes>,
    pub(super) authority: Option<Bytes>,
    pub(super) path: Option<Bytes>,
    pub(super) protocol: Option<Bytes>,
    pub(super) status: Option<Bytes>,
}

impl PseudoFields {
    fn slot(&mut self, pseudo: Pseudo) -> &mut Option<Bytes> {
        match pseudo {
            Pseudo::Method => &mut self.method,
            Pseudo::Scheme => &mut self.scheme,
            Pseudo::Authority => &mut self.authority,
            Pseudo::Path => &mut self.path,
            Pseudo::Protocol => &mut self.protocol,
            Pseudo::Status => &mut self.status,
        }
    }
}

/// A field section read: the pseudo-header fields and the other fields, each
/// in its order.
#[derive(Debug)]
pub(super) struct Section {
    pub(super) pseudo: PseudoFields,
    pub(super) fields: FieldSection,
}

/// Reads the prefix of the field section `payload`, which is a whole HEADERS
/// frame payload, and leaves the lines in it.
#[cfg(test)]
pub(super) fn read_prefix(payload: &mut Bytes) -> Result<SectionPrefix, DecodeHeadError> {
    use nitori_codec::host::DecodeHostExt as _;
    payload
        .sync_decode_unpin::<SectionPrefix>()
        .context(super::PrefixReadSnafu)
}

/// Reads the field section whose `prefix` was read already, as a reader of a
/// stream does to learn what the section waits for before it reads more, and
/// whose lines are `lines`, which is the rest of a HEADERS frame payload,
/// against `table`; and sorts its lines.
///
/// The whole section is read, also after a line breaks a rule of HTTP, so
/// that a failure of QPACK further on is the failure that is reported: it is
/// the more serious one. A section that QPACK read to its end and whose lines
/// break a rule of HTTP is [malformed](Decoded::Malformed), with the
/// Required Insert Count that the decoder acknowledges. A section that needs
/// entries the table has not received is [blocked](Decoded::Blocked), and no
/// line of it is read.
pub(super) fn read_section_after_prefix(
    prefix: SectionPrefix,
    lines: Bytes,
    maximum_size: usize,
    kind: MessageKind,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> Result<Decoded<Section>, DecodeHeadError> {
    let section =
        match read_qpack_section::<_, Vec<u8>, _>(prefix, lines, table, maximum_size, maximum_size)
            .context(PrefixSnafu)?
        {
            SectionStatus::Ready(section) => section,
            SectionStatus::Blocked {
                required_insert_count,
            } => {
                return Ok(Decoded::Blocked {
                    required_insert_count: required_insert_count.get(),
                });
            }
        };
    let required_insert_count = section.required_insert_count.get();
    let mut pseudo = PseudoFields::default();
    let mut fields = FieldSection::new();
    let mut malformed = None;
    let mut seen_field = false;
    for (line, field) in section.fields.enumerate() {
        let field = field.map_err(decode_error)?;
        if malformed.is_none() {
            malformed =
                accept_line(line, field, kind, &mut seen_field, &mut pseudo, &mut fields).err();
        }
    }
    Ok(match malformed {
        Some(source) => Decoded::Malformed {
            source,
            required_insert_count,
        },
        None => Decoded::Ready {
            value: Section { pseudo, fields },
            required_insert_count,
        },
    })
}

/// The failure of reading one field line.
fn decode_error(error: ReadError) -> DecodeHeadError {
    match error {
        ReadError::Line { source } => DecodeHeadError::FieldLine { source },
        // A literal that is longer than the limit of the section is cut off
        // by the section limit first: each line has charged its 32 octets
        // before its literals are read, so the two limits never tie.
        ReadError::SectionTooLarge => DecodeHeadError::TooLarge,
        ReadError::Reference { source } => DecodeHeadError::InvalidReference { source },
    }
}

fn octets(bytes: FieldBytes<Bytes, Vec<u8>, Bytes>) -> Bytes {
    match bytes {
        FieldBytes::Static(bytes) => Bytes::from_static(bytes),
        FieldBytes::Input(bytes) => bytes,
        FieldBytes::Huffman(bytes) => Bytes::from(bytes),
        FieldBytes::Dynamic(bytes) => bytes,
    }
}

fn accept_line(
    line: usize,
    field: Field<Bytes, Vec<u8>, Bytes>,
    kind: MessageKind,
    seen_field: &mut bool,
    pseudo: &mut PseudoFields,
    fields: &mut FieldSection,
) -> Result<(), MalformedMessageError> {
    let Field {
        line: wire_line,
        name,
        value,
    } = field;
    let never_index = matches!(
        wire_line,
        FieldLine::LiteralWithNameReference {
            never_index: true,
            ..
        } | FieldLine::LiteralWithLiteralName {
            never_index: true,
            ..
        }
    );
    let (name, value) = (octets(name), octets(value));
    if name.first() == Some(&b':') {
        if kind == MessageKind::Trailers {
            return PseudoHeaderInTrailersSnafu { line }.fail();
        }
        if *seen_field {
            return PseudoHeaderAfterFieldSnafu { line }.fail();
        }
        let Some(defined) = Pseudo::of(&name) else {
            return UnknownPseudoHeaderSnafu { line }.fail();
        };
        match (kind, defined.is_for_request()) {
            (MessageKind::Request, false) => {
                return ResponsePseudoHeaderInRequestSnafu { line }.fail();
            }
            (MessageKind::Response, true) => {
                return RequestPseudoHeaderInResponseSnafu { line }.fail();
            }
            _ => {}
        }
        let slot = pseudo.slot(defined);
        if slot.is_some() {
            return DuplicatePseudoHeaderSnafu { line }.fail();
        }
        *slot = Some(value);
        return Ok(());
    }
    *seen_field = true;
    if name.iter().any(u8::is_ascii_uppercase) {
        return UppercaseFieldNameSnafu { line }.fail();
    }
    let name = FieldName::new(name).context(InvalidFieldNameSnafu { line })?;
    let value = FieldValue::new(value).context(InvalidFieldValueSnafu { line })?;
    // A request can have TE: whether its value is only `trailers` is a rule
    // of the whole section, which the reader of the request checks.
    let te_of_request = kind == MessageKind::Request && name == FieldName::TE;
    if is_connection_specific(&name) && !te_of_request {
        return ConnectionSpecificFieldSnafu { line }.fail();
    }
    let http_line = if never_index {
        HttpFieldLine {
            name,
            value,
            indexing: FieldIndexing::Never,
        }
    } else {
        HttpFieldLine::with_default_indexing(name, value)
    };
    fields.append(http_line);
    Ok(())
}

/// The field lines of a section that is being written, borrowed from the
/// head that it is written from.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
pub(super) struct Lines<'a> {
    lines: Vec<FieldLine<&'a [u8], &'a [u8]>>,
}

#[cfg(any(test, feature = "test-support"))]
impl<'a> Lines<'a> {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Adds a pseudo-header field.
    pub(super) fn pseudo(&mut self, name: &'static [u8], value: &'a [u8]) {
        self.lines
            .push(field_line(name, value, FieldIndexing::Allow));
    }

    /// Adds each field of `fields`, whose names are lowercase.
    pub(super) fn fields(&mut self, fields: &'a FieldSection) {
        self.lines.extend(
            fields
                .iter()
                .map(|line| field_line(line.name.as_bytes(), line.value.as_bytes(), line.indexing)),
        );
    }

    /// Writes the section to `output`.
    pub(super) fn write(self, output: &mut BytesMut) {
        use nitori_codec::host::EncodeHostExt as _;
        let payload = FieldSectionPayload::new(SectionPrefix::default(), self.lines)
            .expect("a section of valid lines fits u64::MAX");
        output
            .sync_encode_unpin(payload)
            .expect("a BytesMut accepts all bytes written to it");
    }
}

/// The shortest line that gives a field in static mode: its index in the static
/// table if the table has the name and the value (and `indexing` is not
/// [`FieldIndexing::Never`]), else a literal value after the index of the name
/// if the table has the name, else two literals.
#[cfg(any(test, feature = "test-support"))]
fn field_line<'a>(
    name: &'a [u8],
    value: &'a [u8],
    indexing: FieldIndexing,
) -> FieldLine<&'a [u8], &'a [u8]> {
    let mut named = None;
    for (position, (entry_name, entry_value)) in ENTRIES.iter().enumerate() {
        if *entry_name != name {
            continue;
        }
        if indexing != FieldIndexing::Never && *entry_value == value {
            return FieldLine::Indexed {
                index: static_index(position),
            };
        }
        named.get_or_insert(position);
    }
    let never_index = indexing == FieldIndexing::Never;
    match named {
        Some(position) => FieldLine::LiteralWithNameReference {
            never_index,
            name: static_index(position),
            value: literal(value),
        },
        None => FieldLine::LiteralWithLiteralName {
            never_index,
            name: literal(name),
            value: literal(value),
        },
    }
}

#[cfg(any(test, feature = "test-support"))]
fn static_index(position: usize) -> TableIndex {
    let index = Index::try_from(position as u64).expect("the position is in the table");
    TableIndex::Static {
        index: PrefixedField::shortest(index),
    }
}

#[cfg(any(test, feature = "test-support"))]
fn literal(octets: &[u8]) -> StringLiteral<&[u8], &[u8]> {
    StringLiteral::raw(octets).expect("the length of a slice is in the prefixed integer range")
}
