//! QPACK encoder instructions with segmented literals and wire and decoded size limits.
#![feature(impl_trait_in_assoc_type)]
mod common;
mod support;
#[path = "encoder_instruction/writing.rs"]
mod writing;

use bytes::{Bytes, BytesMut};
use common::{Trickle, encoder_stream, next_encoder, octets, plain};
use core::fmt::Debug;
use hatate_qpack::{
    encoder_instruction::{
        DecodeEncoderInstructionError as ReadError, DecodeLiteralError, Duplicate,
        EncoderInstruction as E, EncoderStream, EncoderStreamLimits, InsertWithLiteralName,
        InsertWithNameReference, NameReference, SetDynamicTableCapacity,
    },
    huffman,
    integer::{PrefixedField, PrefixedInt},
    string_literal::{CopiedBytes, JoinedBytes, LiteralBytes, StringLiteral},
};
use nitori_call::{ReceiverAccess, call};
use nitori_io::{Write, prelude::*};

fn int(value: u64) -> PrefixedField {
    PrefixedField::shortest(PrefixedInt::from(value))
}

fn limits(wire: usize, decoded: usize) -> EncoderStreamLimits {
    EncoderStreamLimits {
        max_wire_len: wire,
        max_decoded_len: decoded,
    }
}

#[call(sync)]
async fn insertion<F: ReadChunk<Metadata = ()>, A: ReceiverAccess<Family = F>>(
    io: &mut A,
    bad: bool,
) where
    <F as Read>::Error: Debug,
{
    let mut reader = encoder_stream(io);
    let next = next_encoder(&mut reader, 8, 8).await;
    if bad {
        assert!(matches!(
            next,
            Err(ReadError::Value {
                source: DecodeLiteralError::Huffman {
                    source: huffman::DecodeError::InvalidPadding
                }
            })
        ));
        assert!(matches!(
            next_encoder(&mut reader, 8, 8).await,
            Err(ReadError::Interrupted)
        ));
        return;
    }
    let Some(E::InsertWithLiteralName(InsertWithLiteralName { name, value })) = next.unwrap()
    else {
        panic!()
    };
    assert!(!name.value.is_huffman() && value.value.is_huffman());
    assert_eq!((octets(&name), octets(&value)), (&b"x"[..], &b"a"[..]));
    assert_eq!(
        next_encoder(&mut reader, 1, 0).await.unwrap().unwrap(),
        E::Duplicate(Duplicate {
            index: plain(int(0))
        })
    );
}

#[test]
fn name_then_huffman_value_on_the_same_cursor() {
    let mut good = &[0x41, b'x', 0x81, 0x1f, 0, 0x20][..];
    good.sync_insertion_unpin(false);
    assert_eq!(good, [0x20]);
    let mut bad = &[0x41, b'x', 0x81, 0x18, 0, 0x20][..];
    bad.sync_insertion_unpin(true);
    assert_eq!(bad, [0, 0x20]);
}

#[call(sync)]
async fn budgets<F: ReadChunk<Metadata = ()>, A: ReceiverAccess<Family = F>>(
    io: &mut A,
    wire: usize,
    decoded: usize,
) where
    <F as Read>::Error: Debug,
{
    let mut reader = encoder_stream(io);
    match next_encoder(&mut reader, wire, decoded).await {
        Ok(Some(E::InsertWithLiteralName(InsertWithLiteralName { name, value }))) => {
            assert_eq!((wire, decoded), (8, 9));
            assert_eq!(octets(&name), b"x");
            assert_eq!(octets(&value), b"00000000");
        }
        Err(ReadError::Value {
            source: DecodeLiteralError::WireLimit { source },
        }) => {
            assert_eq!(wire, 7);
            assert_eq!(source.required(), 8);
        }
        Err(ReadError::Value {
            source:
                DecodeLiteralError::Huffman {
                    source: huffman::DecodeError::OutputTooLong { limit },
                },
        }) => {
            assert_eq!(decoded, 8);
            // The name took one of the eight.
            assert_eq!(limit, 7);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_two_budgets_follow_the_name_and_the_value() {
    for (wire, decoded) in [(8, 9), (7, 9), (8, 8)] {
        let mut input = &[0x41, b'x', 0x85, 0, 0, 0, 0, 0, 0x20][..];
        input.sync_budgets_unpin(wire, decoded);
        assert_eq!(
            input,
            if wire == 7 {
                &[0, 0, 0, 0, 0, 0x20][..]
            } else {
                &[0x20][..]
            }
        );
    }
}

/// The kind of the failure of reading the next instruction within `wire`
/// and `decoded`.
#[call(sync)]
async fn failure<F: ReadChunk<Metadata = ()>, A: ReceiverAccess<Family = F>>(
    io: &mut A,
    wire: usize,
    decoded: usize,
) -> &'static str
where
    <F as Read>::Error: Debug,
{
    let mut reader = encoder_stream(io);
    match next_encoder(&mut reader, wire, decoded).await {
        Err(ReadError::Value {
            source: DecodeLiteralError::WireLimit { .. },
        }) => "value wire limit",
        Err(ReadError::Name {
            source: DecodeLiteralError::DecodedLength { .. },
        }) => "name decoded length",
        Err(ReadError::Name {
            source:
                DecodeLiteralError::Huffman {
                    source: huffman::DecodeError::OutputTooLong { .. },
                },
        }) => "name huffman output",
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_value_length_over_the_wire_limit_is_refused_before_its_last_digit() {
    // A static name reference, then a value length whose digits are all
    // continuations: 127 plus 127 is within the limit of 400, and the
    // third digit, worth 127 * 128, is over it.
    let mut wire = vec![0xc0, 0x7f];
    wire.extend([0xff; 20]);
    wire.extend([0x00, 0x20]);
    let mut input = &wire[..];
    assert_eq!(
        input.sync_failure_unpin(400, usize::MAX),
        "value wire limit"
    );
    // The second continuation octet was the last one read.
    assert_eq!(input.len(), wire.len() - 4);
}

#[test]
fn a_raw_name_length_over_the_decoded_limit_is_refused_before_its_last_digit() {
    let mut wire = vec![0x5f];
    wire.extend([0xff; 20]);
    wire.extend([0x00, 0x20]);
    let mut input = &wire[..];
    // 31 is within the limit of 100; 31 plus the next digit is not.
    assert_eq!(
        input.sync_failure_unpin(usize::MAX, 100),
        "name decoded length"
    );
    assert_eq!(input.len(), wire.len() - 2);
}

#[test]
fn a_huffman_name_length_is_not_refused_by_the_decoded_limit() {
    // A Huffman name of 34 octets, within the wire limit: its decoded length
    // is not told by its length, so the prefix is accepted and the decoding
    // reaches the limit of 2 after reading the octets.
    let mut wire = vec![0x7f, 0x03];
    wire.extend([0x00; 34]);
    let mut input = &wire[..];
    assert_eq!(input.sync_failure_unpin(100, 2), "name huffman output");
    assert!(input.len() < wire.len() - 2);
}

#[call(sync)]
async fn reference<F: ReadChunk<Metadata = ()>, A: ReceiverAccess<Family = F>>(
    io: &mut A,
    truncated: bool,
) where
    <F as Read>::Error: Debug,
{
    let mut reader = encoder_stream(io);
    assert_eq!(
        next_encoder(&mut reader, 3, 0).await.unwrap().unwrap(),
        E::SetDynamicTableCapacity(SetDynamicTableCapacity {
            capacity: plain(int(220))
        })
    );
    let next = next_encoder(&mut reader, 64, 64).await;
    if truncated {
        assert!(matches!(
            next,
            Err(ReadError::Value { source: DecodeLiteralError::Truncated { missing } })
                if missing.get() == 12
        ));
        return;
    }
    let Some(E::InsertWithNameReference(InsertWithNameReference {
        name: NameReference::Static { index },
        value,
    })) = next.unwrap()
    else {
        panic!()
    };
    assert_eq!(index.value.value().entry().name, b":authority");
    assert_eq!(octets(&value), b"www.example.com");
}

#[test]
fn appendix_b2_and_truncated_raw_literal() {
    let mut src = &b"\x3f\xbd\x01\xc0\x0fwww.example.com\x20"[..];
    src.sync_reference_unpin(false);
    assert_eq!(src, [0x20]);
    let mut src = &b"\x3f\xbd\x01\xc0\x0fwww"[..];
    src.sync_reference_unpin(true);
    assert!(src.is_empty());
}

#[call(sync)]
async fn across_octets<F: ReadChunk<Metadata = ()>, A: ReceiverAccess<Family = F>>(io: &mut A)
where
    <F as Read>::Error: Debug,
{
    let mut reader = encoder_stream(io);
    let Some(E::InsertWithLiteralName(InsertWithLiteralName { name, value })) =
        next_encoder(&mut reader, 16, 16).await.unwrap()
    else {
        panic!()
    };
    assert!(name.value.is_huffman());
    assert_eq!(octets(&name), b"www.example.com");
    assert_eq!(octets(&value), b"x");
    assert_eq!(
        next_encoder(&mut reader, 1, 0).await.unwrap().unwrap(),
        E::Duplicate(Duplicate {
            index: plain(int(0))
        })
    );
}

#[test]
fn huffman_and_raw_literals_resume_after_each_octet() {
    use core::{
        future::Future,
        pin::{Pin, pin},
        task::{Context, Poll, Waker},
    };
    use nitori_call::CallExecutor;
    // RFC 7541 Appendix C.4 hostname in an RFC 9204 literal name.
    let mut host = Trickle {
        rest: b"\x6c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff\x01x\x00\x20",
        waiting: false,
    };
    {
        let mut call = pin!(CallExecutor::execute(
            Pin::new(&mut host),
            AcrossOctets::new()
        ));
        let mut cx = Context::from_waker(Waker::noop());
        // One wait for each octet of the two instructions.
        for _ in 0..16 {
            assert!(call.as_mut().poll(&mut cx).is_pending());
        }
        assert!(matches!(call.as_mut().poll(&mut cx), Poll::Ready(())));
    }
    assert_eq!(host.rest, [0x20]);
}

#[call(sync)]
async fn borrowed_chunks<F, A>(io: &mut A) -> Vec<&'static [u8]>
where
    F: ReadChunk<Chunk = &'static [u8], Metadata = ()>,
    <F as Read>::Error: Debug,
    A: ReceiverAccess<Family = F>,
{
    let mut reader = encoder_stream(io);
    reader.set_limits(limits(5, 3));
    let next = reader
        .next_instruction::<Vec<&'static [u8]>, Vec<u8>, _, _>()
        .await
        .unwrap()
        .unwrap();
    let E::InsertWithNameReference(InsertWithNameReference {
        name: NameReference::Relative { index },
        value,
    }) = next
    else {
        panic!()
    };
    assert_eq!(index.value, int(0));
    let LiteralBytes::Raw(chunks) = value.value.into_bytes() else {
        panic!()
    };
    chunks
}

#[call(sync)]
async fn shared_chunks<F: ReadChunk<Chunk = Bytes, Metadata = ()>, A: ReceiverAccess<Family = F>>(
    io: &mut A,
) -> Bytes
where
    <F as Read>::Error: Debug,
{
    let mut reader = encoder_stream(io);
    reader.set_limits(limits(5, 3));
    let next = reader
        .next_instruction::<JoinedBytes, BytesMut, _, _>()
        .await
        .unwrap()
        .unwrap();
    let E::InsertWithNameReference(InsertWithNameReference { value, .. }) = next else {
        panic!()
    };
    let LiteralBytes::Raw(bytes) = value.value.into_bytes() else {
        panic!()
    };
    bytes.into_bytes()
}

#[test]
fn raw_literals_keep_the_chunks_of_the_input_without_copying() {
    let wire: &'static [u8] = b"\x80\x03abc\x20";
    let mut input = wire;
    let chunks = input.sync_borrowed_chunks_unpin();
    assert_eq!(chunks.len(), 1);
    assert!(core::ptr::eq(chunks[0], &wire[2..5]));
    assert_eq!(input, [0x20]);
    // A literal that arrives in one chunk of `Bytes` shares its storage.
    let wire = Bytes::from_static(b"\x80\x03abc\x20");
    let mut input = wire.clone();
    let value = input.sync_shared_chunks_unpin();
    assert_eq!(value, &b"abc"[..]);
    assert_eq!(value.as_ptr(), wire[2..].as_ptr());
    assert_eq!(input, &b"\x20"[..]);
}

/// Reads every instruction of `input` within `wire` and `decoded`, and
/// writes each to `output` within the same limits as soon as it is read.
#[call(sync)]
async fn relay<F: ReadChunk<Chunk = Bytes, Metadata = ()>, G: Write<(), Report = ()>>(
    input: &mut impl ReceiverAccess<Family = F>,
    output: &mut impl ReceiverAccess<Family = G>,
    wire: usize,
    decoded: usize,
) -> usize
where
    <F as Read>::Error: Debug,
    <G as Write<()>>::Error: Debug,
{
    let mut reader = EncoderStream::new(input, limits(wire, decoded));
    let mut writer = EncoderStream::new(output, limits(wire, decoded));
    let mut count = 0;
    while let Some(read) = reader
        .next_instruction::<JoinedBytes, BytesMut, _, _>()
        .await
        .unwrap()
    {
        writer.write_instruction(read).await.unwrap();
        count += 1;
    }
    count
}

/// As [`relay`], from a source of borrowed chunks.
#[call(sync)]
async fn relay_copied<F, G>(
    input: &mut impl ReceiverAccess<Family = F>,
    output: &mut impl ReceiverAccess<Family = G>,
) -> usize
where
    F: ReadChunk<Chunk = &'static [u8], Metadata = ()>,
    G: Write<(), Report = ()>,
    <F as Read>::Error: Debug,
    <G as Write<()>>::Error: Debug,
{
    let limits = limits(usize::MAX, usize::MAX);
    let mut reader = EncoderStream::new(input, limits);
    let mut writer = EncoderStream::new(output, limits);
    let mut count = 0;
    while let Some(read) = reader
        .next_instruction::<CopiedBytes, Vec<u8>, _, _>()
        .await
        .unwrap()
    {
        // `Vec<u8>` collects the decoded octets but is not a `Buf`: move
        // them into one that is.
        let value = match read {
            E::SetDynamicTableCapacity(SetDynamicTableCapacity { capacity }) => {
                E::SetDynamicTableCapacity(SetDynamicTableCapacity { capacity })
            }
            E::Duplicate(Duplicate { index }) => E::Duplicate(Duplicate { index }),
            E::InsertWithNameReference(InsertWithNameReference { name, value }) => {
                E::InsertWithNameReference(InsertWithNameReference {
                    name,
                    value: plain(rehome::<7>(value.value)),
                })
            }
            E::InsertWithLiteralName(InsertWithLiteralName { name, value }) => {
                E::InsertWithLiteralName(InsertWithLiteralName {
                    name: plain(rehome::<5>(name.value)),
                    value: plain(rehome::<7>(value.value)),
                })
            }
        };
        writer.write_instruction(value).await.unwrap();
        count += 1;
    }
    count
}

/// The literal with its Huffman octets in `Bytes`, keeping its length
/// prefix of `N` bits.
fn rehome<const N: u8>(
    literal: StringLiteral<CopiedBytes, Vec<u8>>,
) -> StringLiteral<CopiedBytes, Bytes> {
    let padding = literal.length().padding();
    let rebuilt = match literal.into_bytes() {
        LiteralBytes::Raw(bytes) => StringLiteral::raw(bytes).unwrap(),
        LiteralBytes::Huffman(decoded) => StringLiteral::huffman(Bytes::from(decoded)).unwrap(),
    };
    rebuilt.with_length_padding::<N>(padding).unwrap()
}

/// Raw and Huffman literals, names and values, whose length prefixes have
/// a zero group: lengths of at least 31 (names) and 127 (values), so that
/// their prefixes take a continuation octet.
fn padded_literals() -> Vec<u8> {
    let mut wire = vec![0x5f, 0x80, 0x00];
    wire.extend([b'n'; 31]);
    wire.extend([0x7f, 0x80, 0x00]);
    wire.extend([b'v'; 127]);
    // "a" has a five-bit code: 50 of them take 32 octets, 210 take 132.
    let mut name = Vec::new();
    huffman::encode(&mut name, &[b'a'; 50][..]).unwrap();
    assert_eq!(name.len(), 32);
    let mut value = Vec::new();
    huffman::encode(&mut value, &[b'a'; 210][..]).unwrap();
    assert_eq!(value.len(), 132);
    wire.extend([0x7f, 0x81, 0x00]);
    wire.extend(name);
    wire.extend([0xff, 0x85, 0x00]);
    wire.extend(value);
    wire
}

#[test]
fn instructions_read_and_written_back_yield_their_original_octets() {
    let padded = padded_literals();
    let cases: &[&[u8]] = &[
        // RFC 9204 Appendix B.2: capacity 220 and a static name reference.
        b"\x3f\xbd\x01\xc0\x0fwww.example.com",
        // RFC 9204 Appendix B.3: a literal name, a duplicate.
        b"\x4acustom-key\x0ccustom-value\x02",
        // A capacity and a duplicate with one and two zero groups.
        b"\x3f\xbd\x81\x00\x1f\x80\x80\x00",
        // Static and relative name indices with a zero group, the second
        // in the longest encoding a stream reads, of ten continuation
        // octets.
        b"\xff\x80\x00\x00\xbf\x80\x80\x80\x80\x80\x80\x80\x80\x80\x00\x00",
        &padded,
        // Huffman name ("www.example.com") and value ("a").
        b"\x6c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff\x81\x1f",
        // Empty raw and Huffman literals.
        b"\x40\x00\x60\x80\xc0\x80",
    ];
    for &case in cases {
        let wire = Bytes::copy_from_slice(case);
        let mut hosts = (wire.clone(), Vec::new());
        assert!(hosts.sync_relay_unpin(usize::MAX, usize::MAX) > 0);
        assert_eq!(hosts.1, case, "{case:x?}");
    }
    // The same from a source of borrowed chunks, copying the raw octets.
    for &case in cases {
        let wire: &'static [u8] = Vec::leak(case.to_vec());
        let mut hosts = (wire, Vec::new());
        assert!(hosts.sync_relay_copied_unpin() > 0);
        assert_eq!(hosts.1, case, "{case:x?}");
    }
}
