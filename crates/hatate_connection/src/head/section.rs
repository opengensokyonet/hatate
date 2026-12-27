//! What the head of a request, the head of a response and a trailer section
//! share: the field lines of a field section, with the pseudo-header fields
//! kept apart from the fields.

use super::{
    DecodeHeadError, Decoded, InvalidContentLengthSnafu, InvalidHostSnafu, MalformedMessageError,
    PrefixSnafu,
    request::{AuthorityNeed, check_host},
};
use crate::{
    BuildHeaders, ConnectionChoices, DecoderOrigins, DecoderOriginsOf, HeadersKind,
    PseudoHeaderSource, PseudoHeaders, ReceivedFieldLine, ReceivedStart,
    origins::{
        CounterOf, DecodedField, EntryOf, FieldRead, Line, LineOf, Meta, ReadFields,
        ReferencedEntry, WireSource,
    },
    protocol::{AuthorityData, ReadRequest},
    qpack_table::DecoderTable,
    quic::StreamId,
    request_record::{ContentField, ExtendedConnectFacts, ExtendedConnectMarks, RequestFacts},
    request_stream::{ReceivedLineOf, StartOf},
};
use iku_pseudo_headers::{PseudoHeaderCollector, PseudoHeaderKind, ReadPseudoHeaderError};
use iku_semantics::{
    content_length::{ContentLength, ContentLengthKey},
    field::{LowercaseFieldNameError, ParseField, WithIndexing, list},
    host::{HostField, HostFieldError},
    status::StatusCode,
};
use iku_uri::Authority;

use alloc::vec::Vec;
use bytes::Bytes;
#[cfg(any(test, feature = "test-support"))]
use bytes::BytesMut;
use hatate_qpack::field_line::FieldLine;
use hatate_qpack::section::{
    DynamicTable, FieldBytes, ReadError, SectionPrefix, SectionStatus,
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
use hatate_wire::frame::{FrameHeader, HeadersFrameType};
use iku_semantics::connection::is_connection_specific;
use iku_semantics::field::{FieldIndexing, FieldLine as HttpFieldLine, FieldName, FieldValue};
use nitori_io::Value;
use snafu::ResultExt;

/// Only these facts about the message are needed after the builder returns.
/// The stream reader must advance even when the local result is an error.
pub(crate) enum Message {
    Request(RequestFacts),
    Response {
        status: StatusCode,
        content: Option<ContentField>,
    },
    Trailers,
}

pub(crate) struct Received<T> {
    pub(crate) message: Message,
    pub(crate) length: Option<ContentLength>,
    pub(crate) result: T,
}

pub(crate) type Built<B> =
    Received<Result<<B as BuildHeaders>::Output, <B as BuildHeaders>::Error>>;

enum State<B: BuildHeaders, P: ReadRequest<B::Storage, Request = B::Request>, O, F> {
    Pseudo {
        collector: PseudoHeaderCollector<P::Fields, B::Storage>,
        lines: Vec<PseudoHeaderSource<O>>,
        start: F,
    },
    Fields(Ordinary<B>),
    // A required pseudo-header may still turn up after an ordinary field.
    // Keep scanning to diagnose its position before reporting its absence.
    Incomplete(MalformedMessageError),
}

struct Ordinary<B: BuildHeaders> {
    message: Message,
    explicit: Option<Authority<AuthorityData<B::Storage>>>,
    need: AuthorityNeed,
    host: Option<WithIndexing<HostField<AuthorityData<B::Storage>>>>,
    lengths: Vec<FieldValue>,
    builder: Result<B, B::Error>,
}

impl<B: BuildHeaders, P: ReadRequest<B::Storage, Request = B::Request>, O, F> State<B, P, O, F>
where
    B::Line: From<ReceivedFieldLine<O>>,
    F: FnOnce(PseudoHeaders<B::Request>, Vec<PseudoHeaderSource<O>>) -> B::Start,
{
    fn ordinary(
        self,
        kind: HeadersKind,
        advertised: bool,
    ) -> Result<Ordinary<B>, MalformedMessageError> {
        let (fields, lines, start) = match self {
            Self::Fields(ordinary) => return Ok(ordinary),
            Self::Incomplete(error) => return Err(error),
            Self::Pseudo {
                collector,
                lines,
                start,
            } => (collector, lines, start),
        };
        let (message, pseudo, explicit, need) = match kind {
            HeadersKind::Request => {
                let request = P::request(fields)?;
                let info = P::inspect(&request);
                if matches!(info.facts, RequestFacts::ExtendedConnect(_)) && !advertised {
                    return Err(MalformedMessageError::ProtocolNotEnabled);
                }
                if info.options_without_path {
                    return Err(MalformedMessageError::EmptyPath);
                }
                (
                    Message::Request(info.facts),
                    PseudoHeaders::Request(request),
                    info.explicit,
                    info.need,
                )
            }
            HeadersKind::Response => {
                let status = P::response(fields)?;
                if status.value.get() == 101 {
                    return Err(MalformedMessageError::SwitchingProtocols);
                }
                (
                    Message::Response {
                        status: status.value,
                        content: None,
                    },
                    PseudoHeaders::Response(status),
                    None,
                    AuthorityNeed::None,
                )
            }
            HeadersKind::Trailers => (
                Message::Trailers,
                PseudoHeaders::Trailers,
                None,
                AuthorityNeed::None,
            ),
        };
        Ok(Ordinary {
            message,
            explicit,
            need,
            host: None,
            lengths: Vec::new(),
            builder: B::begin(start(pseudo, lines)),
        })
    }
    fn accept<Counter: ReadFields<O>>(
        mut self,
        line: usize,
        Line { field, origin }: Line<O>,
        kind: HeadersKind,
        advertised: bool,
    ) -> Result<Self, MalformedMessageError> {
        use MalformedMessageError as E;
        let never = matches!(
            field.line,
            FieldLine::LiteralWithNameReference {
                never_index: true,
                ..
            } | FieldLine::LiteralWithLiteralName {
                never_index: true,
                ..
            }
        );
        let name = octets(field.name);
        let value = octets(field.value);
        if name.starts_with(b":") {
            if kind == HeadersKind::Trailers {
                return Err(E::PseudoHeaderInTrailers { line });
            }
            let Self::Pseudo {
                collector, lines, ..
            } = &mut self
            else {
                return Err(E::PseudoHeaderAfterField { line });
            };
            let indexing = if never {
                FieldIndexing::Never
            } else {
                FieldIndexing::Allow
            };
            collector
                .read_field(line, &name, value, indexing)
                .map_err(|error| match error {
                    ReadPseudoHeaderError::Unknown { .. } => E::UnknownPseudoHeader { line },
                    ReadPseudoHeaderError::WrongKind { .. } if kind == HeadersKind::Request => {
                        E::ResponsePseudoHeaderInRequest { line }
                    }
                    ReadPseudoHeaderError::WrongKind { .. } => {
                        E::RequestPseudoHeaderInResponse { line }
                    }
                    ReadPseudoHeaderError::Duplicate { .. } => E::DuplicatePseudoHeader { line },
                    ReadPseudoHeaderError::InvalidValue { source, .. } => {
                        P::invalid(source.into_sum())
                    }
                })?;
            if Counter::KEEP_PSEUDO {
                lines.push(PseudoHeaderSource {
                    name,
                    wire: field.line,
                    origin,
                });
            }
            return Ok(self);
        }
        let mut ordinary = match self.ordinary(kind, advertised) {
            Ok(ordinary) => ordinary,
            Err(
                error @ (E::MissingMethod
                | E::MissingScheme
                | E::MissingPath
                | E::ConnectWithoutAuthority
                | E::MissingStatus),
            ) => return Ok(Self::Incomplete(error)),
            Err(error) => return Err(error),
        };
        let name = FieldName::from_lowercase(name).map_err(|error| match error {
            LowercaseFieldNameError::Uppercase { .. } => E::UppercaseFieldName { line },
            LowercaseFieldNameError::Invalid { source } => E::InvalidFieldName { line, source },
        })?;
        let value =
            FieldValue::new(value).map_err(|source| E::InvalidFieldValue { line, source })?;
        let indexing = if never {
            FieldIndexing::Never
        } else {
            FieldIndexing::default_for(&name)
        };
        if kind == HeadersKind::Request && name == FieldName::TE {
            if list::members(value.as_bytes())
                .any(|member| !member.eq_ignore_ascii_case(b"trailers"))
            {
                return Err(E::TeOtherThanTrailers);
            }
        } else if is_connection_specific(&name) {
            return Err(E::ConnectionSpecificField { line });
        }
        if kind == HeadersKind::Request && name == FieldName::HOST {
            if ordinary.host.is_some() {
                return Err(E::InvalidHost {
                    source: HostFieldError::Repeated,
                });
            }
            let host = HostField::from_data(AuthorityData::<B::Storage>::from(
                value.clone().into_bytes(),
            ))
            .context(InvalidHostSnafu)?;
            ordinary.host = Some(WithIndexing {
                value: host,
                indexing,
            });
        } else if kind != HeadersKind::Trailers && name == FieldName::CONTENT_LENGTH {
            // Retain only length values for the combined list parser, including
            // empty members and error offsets across multiple lines.
            ordinary.lengths.push(value.clone());
        }
        // Check the wire names even if the builder ignores this line or
        // already returned a local error. Keep only the field kind.
        if let Message::Request(RequestFacts::ExtendedConnect(ExtendedConnectFacts {
            marks: ExtendedConnectMarks { content, .. },
            ..
        }))
        | Message::Response { content, .. } = &mut ordinary.message
        {
            if name == FieldName::CONTENT_LENGTH {
                *content = Some(ContentField::Length);
            } else if content.is_none() && name.as_bytes() == b"content-type" {
                *content = Some(ContentField::Type);
            }
        }
        if let Ok(builder) = &mut ordinary.builder
            && let Err(error) = builder.push(
                ReceivedFieldLine {
                    line: HttpFieldLine {
                        name,
                        value,
                        indexing,
                    },
                    wire: field.line,
                    origin,
                }
                .into(),
            )
        {
            ordinary.builder = Err(error);
        }
        Ok(Self::Fields(ordinary))
    }
}

impl<B: BuildHeaders> Ordinary<B> {
    fn finish(self) -> Result<Built<B>, MalformedMessageError> {
        let length = ContentLengthKey::parse_field(self.lengths.into_iter())
            .context(InvalidContentLengthSnafu)?;
        let fallback = check_host(self.explicit.as_ref(), self.host, self.need)?;
        Ok(Received {
            message: self.message,
            length,

            result: self.builder.and_then(|builder| builder.finish(fallback)),
        })
    }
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

/// The part of a section common to the request reader and a whole
/// section being checked in memory.
struct Compressed {
    prefix: SectionPrefix,
    lines: Bytes,
    maximum_size: usize,
}

/// Decode the field section of an in-memory fixture without fabricating
/// a frame header, stream ID or metadata.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn read_section_after_prefix<
    B: BuildHeaders<
            Request = crate::RequestPseudoHeaders,
            Start = PseudoHeaders,
            Line = HttpFieldLine,
        >,
    P: ReadRequest<B::Storage, Request = B::Request>,
>(
    prefix: SectionPrefix,
    lines: Bytes,
    maximum_size: usize,
    kind: HeadersKind,
    advertised: bool,
    table: &impl DynamicTable<Bytes = Bytes>,
) -> Result<Decoded<Built<B>>, DecodeHeadError> {
    collect::<B, P, (), ()>(
        Compressed {
            prefix,
            lines,
            maximum_size,
        },
        kind,
        advertised,
        table,
        |pseudo, _| pseudo,
        |_| unreachable!("a section in memory has no origin recorder"),
    )
}

/// Sources available to the decoder for one HEADERS frame. The prefix is
/// moved to the builder once the section is no longer blocked.
pub(crate) struct ReceivedSection<'a, C: ConnectionChoices> {
    pub(crate) stream: StreamId,
    pub(crate) header: FrameHeader<HeadersFrameType, &'a Meta<C>>,
    pub(crate) prefix: &'a mut Option<Value<SectionPrefix, Meta<C>>>,
    pub(crate) lines: Bytes,
    pub(crate) position: Option<u64>,
    pub(crate) reads: Option<&'a [FieldRead<Meta<C>>]>,
}

/// Borrow the original reads overlapping each field in order. A read
/// crossing a boundary is lent more than once, with its range intact.
pub(crate) fn read_received_section<
    B: BuildHeaders,
    P: ReadRequest<B::Storage, Request = B::Request>,
    C: ConnectionChoices,
>(
    input: ReceivedSection<'_, C>,
    kind: HeadersKind,
    advertised: bool,
    table: &DecoderTable<EntryOf<C>>,
    origins: &mut DecoderOriginsOf<C>,
) -> Result<Decoded<Built<B>>, DecodeHeadError>
where
    B::Start: for<'m> From<StartOf<'m, B::Request, C>>,
    B::Line: From<ReceivedLineOf<C>>,
{
    // invariant: a blocked section consumed no fields and did not call
    // begin. A ready or invalid section is never retried.
    let prefix = input
        .prefix
        .as_ref()
        .expect("prefix is present until begin")
        .value;
    let mut position = input.position;
    let mut reads = input.reads.unwrap_or(&[]);
    collect::<B, P, LineOf<C>, CounterOf<C>>(
        Compressed {
            prefix,
            lines: input.lines,
            maximum_size: crate::message::maximum_section_size(),
        },
        kind,
        advertised,
        table,
        |pseudo, lines| {
            // invariant: the transition out of the pseudo-headers runs once.
            let prefix = input.prefix.take().expect("begin is called once");
            ReceivedStart {
                pseudo,
                header: input.header,
                prefix,
                lines,
            }
            .into()
        },
        |source| {
            // invariant: only a field reader paired with a position counter
            // invokes this callback. QPACK consumed exactly encoded_len.
            let cursor = position.as_mut().expect("recorded fields have positions");
            let range = *cursor..*cursor + source.encoded_len as u64;
            *cursor = range.end;
            while reads
                .first()
                .is_some_and(|read| read.range.end <= range.start)
            {
                reads = &reads[1..];
            }
            let overlaps = input.reads.map(|_| {
                let count = reads
                    .iter()
                    .take_while(|read| read.range.start < range.end)
                    .count();
                &reads[..count]
            });
            let reference = source.absolute_index.map(|index| ReferencedEntry {
                index,
                // invariant: QPACK resolved this index in the same immutable table.
                entry: table
                    .origin(index)
                    .expect("the referenced entry is present"),
            });
            origins.field(DecodedField {
                stream: input.stream,
                range,
                reads: overlaps,
                reference,
                wire: &source.field.line,
                name: source.field.name.as_ref(),
                value: source.field.value.as_ref(),
            })
        },
    )
}

/// Keep decoding after a malformed HTTP field or a local builder error.
/// QPACK failures take precedence, and a section decoded to its end must
/// be acknowledged even if HTTP cannot accept it.
fn collect<
    B: BuildHeaders,
    P: ReadRequest<B::Storage, Request = B::Request>,
    O,
    Counter: ReadFields<O>,
>(
    Compressed {
        prefix,
        lines,
        maximum_size,
    }: Compressed,
    kind: HeadersKind,
    advertised: bool,
    table: &impl DynamicTable<Bytes = Bytes>,
    start: impl FnOnce(PseudoHeaders<B::Request>, Vec<PseudoHeaderSource<O>>) -> B::Start,
    mut record: impl FnMut(&WireSource) -> O,
) -> Result<Decoded<Built<B>>, DecodeHeadError>
where
    B::Line: From<ReceivedFieldLine<O>>,
{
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
    let direction = if kind == HeadersKind::Response {
        PseudoHeaderKind::Response
    } else {
        PseudoHeaderKind::Request
    };
    // The built-in list has one declaration for each distinct HTTP name.
    let mut state = Ok(State::<B, P, O, _>::Pseudo {
        collector: P::collector(direction),
        lines: Vec::new(),
        start,
    });
    let mut fields = section.fields;
    let lines = core::iter::from_fn(|| Counter::next(&mut fields, &mut record));
    for (line, field) in lines.enumerate() {
        let field = field.map_err(decode_error)?;
        state = state.and_then(|s| s.accept::<Counter>(line, field, kind, advertised));
    }
    Ok(
        match state.and_then(|s| s.ordinary(kind, advertised)?.finish()) {
            Ok(value) => Decoded::Ready {
                value,
                required_insert_count,
            },
            Err(source) => Decoded::Malformed {
                source,
                required_insert_count,
            },
        },
    )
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

/// Static encoding for test fixtures, using the production field order and policies.
#[cfg(any(test, feature = "test-support"))]
pub(crate) fn encode_headers(headers: &crate::Headers, output: &mut BytesMut) {
    use nitori_codec::host::EncodeHostExt as _;
    let fields = crate::headers::flatten_headers(headers.clone());
    let lines = fields
        .iter()
        .map(|f| field_line(&f.name, &f.value, f.indexing));
    let payload = FieldSectionPayload::new(SectionPrefix::default(), lines)
        .expect("an in-memory field section fits u64");
    output
        .sync_encode_unpin(payload)
        .expect("BytesMut accepts every byte");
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
