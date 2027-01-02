//! QPACK field section encoding, decoding and error handling.
mod support;

use bytes::{Buf, Bytes, BytesMut};
use core::{
    pin::Pin,
    task::{Context, Poll},
};
use hatate_qpack::{
    field_line::{self, FieldLine, TableIndex},
    integer::{PrefixedField, PrefixedInt},
    section::{
        AbsoluteIndex, DecodeSectionPrefixError, EmptyTable, EncodeFieldSectionError, Field,
        FieldBytes, FieldSectionPayload, FieldSectionPayloadError, Fields, InsertCount,
        PrefixError, ReadError, ReferenceError, Section, SectionPrefix, SectionStatus,
    },
    static_table::Index,
    string_literal::StringLiteral,
};
use nitori_call::{Operation, Receivers, RootOperation, family_receiver};
use nitori_codec::host::{DecodeHostExt, DecodeOperation, EncodeHostExt as _};
use nitori_io::{Combine, KnownLen as _, Write, WriteSegment, calls::WriteAllError};
use sakuya_var_int::VarInt;
use support::{huffman, raw, read_whole};

type Static<'t, S, H> = Section<'t, S, H, EmptyTable>;

/// A section against the empty table, which is never blocked.
fn section<S, H>(
    wire: S,
    max_literal_len: usize,
    max_section_size: usize,
) -> Result<Static<'static, S, H>, PrefixError>
where
    S: bytes::Buf + nitori_bytes::SplitTo + DecodeHostExt + Unpin,
    S::Receivers: Receivers,
    DecodeOperation<SectionPrefix>: RootOperation<S::Receivers>
        + Operation<S::Receivers, Output = Result<SectionPrefix, DecodeSectionPrefixError<!>>>,
{
    read_whole(wire, &EmptyTable, max_literal_len, max_section_size).map(|status| match status {
        SectionStatus::Ready(section) => section,
        SectionStatus::Blocked { .. } => panic!("the empty table blocked a section"),
    })
}

fn read(
    wire: &[u8],
    max_literal_len: usize,
    max_section_size: usize,
) -> Result<Fields<'static, &[u8], BytesMut, EmptyTable>, PrefixError> {
    section(wire, max_literal_len, max_section_size).map(|section| section.fields)
}

fn static_index(number: u64) -> TableIndex {
    TableIndex::Static {
        index: PrefixedField::shortest(Index::try_from(number).unwrap()),
    }
}

fn never_index(field: &Field<impl Sized, impl Sized, impl Sized>) -> bool {
    match field.line {
        FieldLine::Indexed { .. } => false,
        FieldLine::LiteralWithNameReference { never_index, .. }
        | FieldLine::LiteralWithLiteralName { never_index, .. } => never_index,
    }
}

fn zero_prefix() -> SectionPrefix {
    SectionPrefix::default()
}

fn encode_section<S: Buf, H: Buf>(
    prefix: SectionPrefix,
    lines: impl IntoIterator<Item = FieldLine<S, H>>,
) -> Vec<u8> {
    let payload = FieldSectionPayload::new(prefix, lines).unwrap();
    let expected_len = payload.known_len();
    let mut out = Vec::new();
    out.sync_encode_unpin(payload).unwrap();
    assert_eq!(out.len() as u64, expected_len);
    out
}

#[test]
fn appendix_b1_reads_and_writes_a_complete_section() {
    let wire = b"\x00\x00\x51\x0b/index.html";
    let Section {
        prefix,
        required_insert_count,
        base,
        mut fields,
    } = section::<_, BytesMut>(&wire[..], 11, 48).unwrap();
    assert_eq!(prefix, SectionPrefix::default());
    assert_eq!(
        (required_insert_count, base),
        (InsertCount::ZERO, InsertCount::ZERO)
    );
    let field = fields.next().unwrap().unwrap();
    assert_eq!(field.name, FieldBytes::Static(b":path"));
    let FieldBytes::Input(value) = field.value else {
        panic!()
    };
    assert_eq!(value, b"/index.html");
    assert_eq!(value.as_ptr(), wire[4..].as_ptr());
    assert!(!never_index(&field));
    assert!(fields.next().is_none());
    let lines = [FieldLine::<&[u8], &[u8]>::LiteralWithNameReference {
        never_index: false,
        name: static_index(1),
        value: raw(&b"/index.html"[..]),
    }];
    let out = encode_section(prefix, lines);
    assert_eq!(out, wire);
    // The line that was read writes back the same octets.
    let again = encode_section(prefix, [field.line]);
    assert_eq!(again, wire);
}

#[test]
fn prefix_is_eager_and_section_errors_are_terminal() {
    assert!(matches!(
        read(&[1, 0][..], 0, 0),
        Err(PrefixError::ImpossibleInsertCount { .. })
    ));
    assert!(matches!(
        read(&[0, 0x80][..], 0, 0),
        Err(PrefixError::NegativeBase { .. })
    ));
    for wire in [&[0, 0][..], &[0, 1], &[0, 0x7f, 0x80, 0]] {
        let mut empty = read(wire, 0, 0).unwrap();
        assert!(empty.next().is_none());
        assert!(empty.next().is_none());
    }
    let mut fields = read(&[0, 0, 0xd1, 0x51][..], 20, 128).unwrap();
    assert_eq!(fields.next().unwrap().unwrap().value.as_ref(), b"GET");
    assert!(matches!(fields.next(), Some(Err(ReadError::Line { .. }))));
    assert!(fields.next().is_none());
    let out = encode_section(zero_prefix(), Vec::<FieldLine<Bytes, Bytes>>::new());
    assert_eq!(out, [0, 0]);
}

#[test]
fn padded_prefixes_read_back_and_write_their_original_octets() {
    for wire in [
        &[0x00, 0x05][..],
        &[0x00, 0x7f, 0x80, 0x00],
        &[0x00, 0x7f, 0x81, 0x80, 0x80, 0x00],
    ] {
        let Section {
            prefix, mut fields, ..
        } = section::<_, BytesMut>(wire, 0, 0).unwrap();
        assert!(fields.next().is_none());
        assert!(!prefix.is_negative());
        assert_eq!(prefix.encoded_insert_count().value(), PrefixedInt::ZERO);
        let out = encode_section(prefix, Vec::<FieldLine<Bytes, Bytes>>::new());
        assert_eq!(out, wire);
    }
    let padded = SectionPrefix::new(
        PrefixedField::shortest(PrefixedInt::ZERO),
        false,
        PrefixedField::new::<7>(PrefixedInt::from(128u8), 3).unwrap(),
    )
    .unwrap();
    let out = encode_section(padded, Vec::<FieldLine<Bytes, Bytes>>::new());
    assert_eq!(out, [0x00, 0x7f, 0x81, 0x80, 0x80, 0x00]);
}

#[test]
fn dynamic_prefixes_and_references_are_accepted_by_payload() {
    let prefix = SectionPrefix::encode(
        InsertCount::new(2),
        InsertCount::new(1),
        VarInt::from_u32(220),
    )
    .unwrap();
    let lines = [
        FieldLine::<&[u8], &[u8]>::Indexed {
            index: TableIndex::PostBase {
                index: PrefixedField::shortest(PrefixedInt::ZERO),
            },
        },
        FieldLine::LiteralWithNameReference {
            never_index: true,
            name: TableIndex::Relative {
                index: PrefixedField::shortest(PrefixedInt::ZERO),
            },
            value: raw(&b"hi"[..]),
        },
    ];
    let payload = FieldSectionPayload::new(prefix, lines).unwrap();
    let expected_len = payload.known_len();
    let mut out = Vec::new();
    out.sync_encode_unpin(payload).unwrap();
    assert_eq!(out.len() as u64, expected_len);
    assert_eq!(out, b"\x03\x80\x10\x60\x02hi");
}

#[test]
fn resolved_sizes_and_per_literal_limits_are_independent() {
    let wire = &[0, 0, 0xd1, 0xd7][..];
    let ok = read(wire, 0, 86)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(ok[1].value.as_ref(), b"https");
    let mut short = read(wire, 0, 85).unwrap();
    assert!(short.next().unwrap().is_ok());
    assert!(matches!(
        short.next(),
        Some(Err(ReadError::SectionTooLarge))
    ));
    assert!(short.next().is_none());
    // :path uses five octets from the static table; its raw value uses one.
    for (per_literal, total, section_error) in [(10, 37, true), (0, 38, false), (0, 37, false)] {
        let mut fields = read(&b"\x00\x00\x51\x01z"[..], per_literal, total).unwrap();
        let error = fields.next().unwrap().unwrap_err();
        assert_eq!(matches!(error, ReadError::SectionTooLarge), section_error);
        assert!(fields.next().is_none());
    }
    for (size, ok) in [(31, false), (32, true)] {
        let mut fields = read(&[0, 0, 0x20, 0][..], 0, size).unwrap();
        assert_eq!(fields.next().unwrap().is_ok(), ok);
    }
    let wire = &b"\x00\x00\x21x\x85\x00\x00\x00\x00\x00"[..];
    let mut over = read(wire, 8, 40).unwrap();
    assert!(matches!(over.next(), Some(Err(ReadError::SectionTooLarge))));
    let field = read(wire, 8, 41).unwrap().next().unwrap().unwrap();
    assert!(matches!(field.value, FieldBytes::Huffman(ref data) if data.as_ref() == b"00000000"));
}

#[test]
fn repeated_names_keep_their_order_storage_and_never_index_bit() {
    let wire = Bytes::from_static(b"\x00\x00\x71\x01A\x51\x81\x1f\x31x\x01z");
    let Section { prefix, fields, .. } = section::<_, BytesMut>(wire.clone(), 1, 256).unwrap();
    let fields = fields.collect::<Result<Vec<_>, _>>().unwrap();
    assert_eq!(fields.len(), 3);
    assert!(
        matches!(&fields[0], Field {name: FieldBytes::Static(b":path"), value: FieldBytes::Input(bytes), ..} if bytes.as_ptr()==wire[4..].as_ptr())
    );
    assert!(never_index(&fields[0]));
    assert!(
        matches!(&fields[1], Field {name: FieldBytes::Static(b":path"), value: FieldBytes::Huffman(bytes), ..} if bytes.as_ref()==b"a")
    );
    assert!(!never_index(&fields[1]));
    assert_eq!(fields[2].name.as_ref(), b"x");
    assert!(never_index(&fields[2]));
    assert_eq!(fields[2].value.as_ref(), b"z");
    let out = encode_section(
        prefix,
        fields.iter().map(|field| FieldLine::from(&field.line)),
    );
    assert_eq!(out, wire);
}

#[test]
fn dynamic_references_fail_before_reading_an_associated_value() {
    for (tag, indexed) in [(0x80, true), (0x10, true), (0x40, false), (0x00, false)] {
        let wire = [0, 0, 0xd1, tag, 0xff];
        let mut fields = read(&wire[..], 0, 128).unwrap();
        assert!(fields.next().unwrap().is_ok());
        let Some(Err(ReadError::Reference { source })) = fields.next() else {
            panic!()
        };
        // With no entries, Base is 0: a relative index has nothing below
        // Base, and a post-Base index is not below the Required Insert Count.
        let relative = matches!(tag, 0x80 | 0x40);
        let zero = PrefixedInt::ZERO;
        let expected = if relative {
            ReferenceError::RelativeIndexOutOfRange {
                index: zero,
                base: InsertCount::ZERO,
            }
        } else {
            ReferenceError::NotRequired {
                absolute_index: AbsoluteIndex::ZERO,
                required_insert_count: InsertCount::ZERO,
            }
        };
        assert_eq!(source, expected);
        assert!(fields.next().is_none());
        // The payload accepts dynamic references and encodes them.
        let index = PrefixedField::shortest(zero);
        let reference = if relative {
            TableIndex::Relative { index }
        } else {
            TableIndex::PostBase { index }
        };
        let dynamic = if indexed {
            FieldLine::Indexed { index: reference }
        } else {
            FieldLine::LiteralWithNameReference {
                never_index: true,
                name: reference,
                value: raw(&b""[..]),
            }
        };
        let lines = [
            FieldLine::<&[u8], &[u8]>::Indexed {
                index: static_index(17),
            },
            dynamic,
        ];
        let out = encode_section(zero_prefix(), lines);
        assert!(out.starts_with(&[0, 0, 0xd1]));
    }
}

fn rows() -> [FieldLine<&'static [u8], &'static [u8]>; 2] {
    [
        FieldLine::Indexed {
            index: static_index(17),
        },
        FieldLine::LiteralWithLiteralName {
            never_index: true,
            name: raw(&b"x"[..]),
            value: huffman(&b"a"[..]),
        },
    ]
}

#[derive(Debug, PartialEq, Eq)]
struct Boom;

struct Narrow {
    room: usize,
    chunk_limit: usize,
    bytes: Vec<u8>,
}

family_receiver!(impl [] for Narrow);

impl Write<()> for Narrow {
    type Error = Boom;
    type Report = ();

    fn poll_write<'visit, Input: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        _cx: &mut Context<'_>,
        input: &mut Input,
        _options: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, Boom>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        if !input.has_remaining() {
            return Poll::Ready(Ok(None));
        }
        if this.room == 0 {
            return Poll::Ready(Err(Boom));
        }
        let count = input.chunk().len().min(this.chunk_limit).min(this.room);
        this.bytes.extend_from_slice(&input.chunk()[..count]);
        input.advance(count);
        this.room -= count;
        Poll::Ready(Ok(Some(WriteSegment {
            count: core::num::NonZeroUsize::new(count).unwrap(),
            report: (),
        })))
    }
}

#[test]
fn short_destinations_and_segmented_sinks_preserve_exact_bytes_and_report_errors() {
    let expected = [0, 0, 0xd1, 0x31, b'x', 0x81, 0x1f];
    for capacity in 0..expected.len() {
        let mut buf = [0xa5; 7];
        let mut dst = &mut buf[..capacity];
        let payload = FieldSectionPayload::new(zero_prefix(), rows()).unwrap();
        assert_eq!(payload.known_len(), 7);
        let error = dst.sync_encode_unpin(payload).unwrap_err();
        if capacity < 2 {
            assert!(matches!(
                error,
                EncodeFieldSectionError::Prefix {
                    source: WriteAllError::WriteZero { .. }
                }
            ));
        } else {
            let line_index = usize::from(capacity >= 3);
            assert!(matches!(
                error,
                EncodeFieldSectionError::Line {
                    index,
                    source: WriteAllError::WriteZero { .. }
                } if index == line_index
            ));
        }
        assert_eq!(&buf[..capacity], &expected[..capacity]);
        assert_eq!(&buf[capacity..], &vec![0xa5; 7 - capacity][..]);
    }
    let mut buf = BytesMut::new();
    buf.sync_encode_unpin(FieldSectionPayload::new(zero_prefix(), rows()).unwrap())
        .unwrap();
    assert_eq!(buf.as_ref(), expected);
    let mut exact = [0; 7];
    (&mut exact[..])
        .sync_encode_unpin(FieldSectionPayload::new(zero_prefix(), rows()).unwrap())
        .unwrap();
    assert_eq!(exact, expected);

    // Segmented sink failing at each byte position names prefix vs line index.
    for room in 0..expected.len() {
        let mut sink = Narrow {
            room,
            chunk_limit: 1,
            bytes: Vec::new(),
        };
        let payload = FieldSectionPayload::new(zero_prefix(), rows()).unwrap();
        let error = sink.sync_encode_unpin(payload).unwrap_err();
        if room < 2 {
            assert!(matches!(
                error,
                EncodeFieldSectionError::Prefix {
                    source: WriteAllError::Receiver { source: Boom, .. }
                }
            ));
        } else {
            let line_index = usize::from(room >= 3);
            assert!(matches!(
                error,
                EncodeFieldSectionError::Line {
                    index,
                    source: WriteAllError::Receiver { source: Boom, .. }
                } if index == line_index
            ));
        }
        assert_eq!(sink.bytes, &expected[..room]);
    }
}

#[test]
fn segmented_destination_can_cross_several_encoded_chunks() {
    let octets = [b'x'; 670];
    let line = FieldLine::<&[u8], &[u8]>::LiteralWithLiteralName {
        never_index: true,
        name: raw(&octets[..]),
        value: huffman(&octets[..]),
    };
    let payload = FieldSectionPayload::new(zero_prefix(), [line]).unwrap();
    let expected_len = payload.known_len();
    let mut sink = Narrow {
        room: usize::MAX,
        chunk_limit: 7,
        bytes: Vec::new(),
    };
    sink.sync_encode_unpin(payload).unwrap();
    assert_eq!(sink.bytes.len() as u64, expected_len);
    let mut fields = read(&sink.bytes, 670, 1372).unwrap();
    let field = fields.next().unwrap().unwrap();
    assert_eq!(field.name.as_ref(), &octets);
    assert_eq!(field.value.as_ref(), &octets);
    assert!(fields.next().is_none());
}

#[test]
fn invalid_line_padding_reports_line_index_at_construction() {
    let bad = FieldLine::<&[u8], &[u8]>::Indexed {
        index: TableIndex::Static {
            // 20 needs continuations at a 4-bit prefix, so padding 1 is valid
            // there, but fits directly in Indexed's 6-bit prefix.
            index: PrefixedField::new::<4>(Index::try_from(20u64).unwrap(), 1).unwrap(),
        },
    };
    let lines = [
        FieldLine::Indexed {
            index: static_index(17),
        },
        bad,
    ];
    let error = FieldSectionPayload::new(zero_prefix(), lines).unwrap_err();
    assert!(matches!(
        error,
        FieldSectionPayloadError::Line {
            index: 1,
            source: field_line::PrepareError::Index { .. }
        }
    ));
}

#[test]
fn lines_cloned_borrowed_or_moved_write_the_same_section() {
    struct Entry {
        line: FieldLine<&'static [u8], &'static [u8]>,
    }
    let lines = vec![
        FieldLine::Indexed {
            index: static_index(17),
        },
        FieldLine::LiteralWithNameReference {
            never_index: false,
            name: static_index(1),
            value: raw(&b"value"[..]),
        },
        FieldLine::Indexed {
            index: static_index(25),
        },
    ];
    let by_iter = encode_section(zero_prefix(), lines.iter().cloned());
    let entries: Vec<Entry> = lines.iter().cloned().map(|line| Entry { line }).collect();
    let by_field = encode_section(
        zero_prefix(),
        entries.iter().map(|entry| FieldLine::from(&entry.line)),
    );
    assert_eq!(by_iter, by_field);
    assert_eq!(by_iter[..2], [0, 0]);
    let again = encode_section(zero_prefix(), lines);
    assert_eq!(again, by_iter);
}

#[derive(Clone, Copy)]
struct LargeBuf(usize);

impl Buf for LargeBuf {
    fn remaining(&self) -> usize {
        self.0
    }

    fn chunk(&self) -> &[u8] {
        &[]
    }

    fn advance(&mut self, cnt: usize) {
        self.0 -= cnt;
    }
}

impl nitori_io::KnownLen for LargeBuf {
    type Length = u64;
    fn known_len(&self) -> u64 {
        self.0 as u64
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
struct ChunkSum(usize);

impl Combine for ChunkSum {
    fn combine(self, other: Self) -> Self {
        Self(self.0 + other.0)
    }
}

struct ReportingSink {
    bytes: Vec<u8>,
}

family_receiver!(impl [] for ReportingSink);

impl Write<()> for ReportingSink {
    type Error = !;
    type Report = ChunkSum;

    fn poll_write<'visit, Input: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        _cx: &mut Context<'_>,
        input: &mut Input,
        _options: &(),
    ) -> Poll<Result<Option<WriteSegment<ChunkSum>>, !>>
    where
        Self: 'visit,
    {
        let this = host.get_pin_mut().get_mut();
        if !input.has_remaining() {
            return Poll::Ready(Ok(None));
        }
        let chunk = input.chunk();
        let len = chunk.len().min(2);
        this.bytes.extend_from_slice(&chunk[..len]);
        input.advance(len);
        Poll::Ready(Ok(Some(WriteSegment {
            count: core::num::NonZeroUsize::new(len).unwrap(),
            report: ChunkSum(len),
        })))
    }
}

#[test]
fn payload_prefix_known_len_too_long_report_combine_and_unbounded_size_hint() {
    let prefix = SectionPrefix::encode(
        InsertCount::new(1),
        InsertCount::new(1),
        VarInt::from_u32(64),
    )
    .unwrap();
    let payload = FieldSectionPayload::new(prefix, rows()).unwrap();
    assert_eq!(payload.prefix(), prefix);
    let expected_len = payload.known_len();

    let mut sink = ReportingSink { bytes: Vec::new() };
    let report = sink.sync_encode_unpin(payload).unwrap();
    assert_eq!(report, ChunkSum(sink.bytes.len()));
    assert_eq!(sink.bytes.len() as u64, expected_len);

    // Zero-allocation large stub Buf triggers FieldSectionPayloadError::TooLong.
    let huge_line = FieldLine::<LargeBuf, &[u8]>::LiteralWithNameReference {
        never_index: false,
        name: static_index(1),
        value: StringLiteral::raw(LargeBuf(usize::MAX)).unwrap(),
    };
    assert_eq!(
        FieldSectionPayload::new(zero_prefix(), [huge_line]).unwrap_err(),
        FieldSectionPayloadError::TooLong
    );

    // Unbounded size_hint on an invalid line does not panic and fails on index 0.
    let bad_line = FieldLine::<&[u8], &[u8]>::Indexed {
        index: TableIndex::Static {
            index: PrefixedField::new::<4>(Index::try_from(20u64).unwrap(), 1).unwrap(),
        },
    };
    assert!(matches!(
        FieldSectionPayload::new(zero_prefix(), core::iter::repeat(bad_line)),
        Err(FieldSectionPayloadError::Line {
            index: 0,
            source: field_line::PrepareError::Index { .. }
        })
    ));

    // Unbounded lower size_hint on a finite valid iterator also succeeds without over-allocating.
    struct LyingHint<I>(I);
    impl<I: Iterator> Iterator for LyingHint<I> {
        type Item = I::Item;
        fn next(&mut self) -> Option<Self::Item> {
            self.0.next()
        }
        fn size_hint(&self) -> (usize, Option<usize>) {
            (usize::MAX, None)
        }
    }
    let valid = FieldSectionPayload::new(zero_prefix(), LyingHint(rows().into_iter())).unwrap();
    assert_eq!(valid.known_len(), 7);
}

#[test]
fn invalid_name_precedes_capacity_and_has_the_same_cause_in_a_section() {
    // Two bytes need continuations at one prefix bit but fit in the
    // three-bit name length of a literal field line.
    let line = FieldLine::<&[u8], &[u8]>::LiteralWithLiteralName {
        never_index: false,
        name: StringLiteral::raw(&b"ab"[..])
            .unwrap()
            .with_length_padding::<1>(1)
            .unwrap(),
        value: StringLiteral::raw(&b"v"[..]).unwrap(),
    };
    let mut destination = [0xaa];
    let field_line::WriteError::Prepare { source } =
        field_line::write_field_line(&mut &mut destination[..], line.clone()).unwrap_err()
    else {
        panic!("capacity checked before the invalid name");
    };
    assert_eq!(destination, [0xaa]);
    assert!(matches!(
        source,
        field_line::PrepareError::Name {
            source: hatate_qpack::string_literal::WriteError::Padding { .. }
        }
    ));
    assert_eq!(
        FieldSectionPayload::new(zero_prefix(), [line]).unwrap_err(),
        FieldSectionPayloadError::Line { index: 0, source }
    );
}
