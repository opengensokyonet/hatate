#![feature(impl_trait_in_assoc_type)]
//! The metadata of the bytes of an instruction, merged into what is read
//! from them, and the reports of what is written.
mod common;
mod support;

use bytes::{Buf, BufMut};
use common::{Collected, octets, plain};
use core::{
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};
use hatate_qpack::{
    decoder_instruction::{
        DecoderInstruction as D, DecoderStream, DecoderStreamLimits, Increment,
        InsertCountIncrement, SectionAcknowledgment, StreamCancellation, StreamId,
    },
    encoder_instruction::{
        Duplicate, EncodeEncoderInstructionError, EncoderInstruction, EncoderInstructionOutput,
        EncoderStream, EncoderStreamLimits, InsertWithLiteralName, InsertWithNameReference,
        NameReference, SetDynamicTableCapacity,
    },
    integer::{PrefixedField, PrefixedInt},
    static_table::Index,
    string_literal::StringLiteral,
};
use nitori_call::{
    CallExecutor, Direct, Emitter, Operation, ReceiverAccess, ReceiverSlot, Start, call,
    family_receiver,
};
use nitori_codec::{
    EncodeInto, EncodeOn, EncodedLen, KnownLen, Widen,
    payload::{Buffered, Chunks, Fill},
};
use nitori_io::{
    AtEnd, ChunkSegment, Combine, ExactLen, Read, ReadChunk, ReadSegment, Value, Write,
    WriteSegment, calls::CopyTotal,
};
use support::{huffman, raw};

/// An instruction as these tests read it.
type E<M = ()> = EncoderInstruction<Collected, Vec<u8>, M>;

/// The positions in the stream of the bytes read, in the order they were
/// merged: a metadata that shows which segments were merged and how.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Positions(Vec<usize>);

impl Combine for Positions {
    fn combine(mut self, next: Self) -> Self {
        self.0.extend(next.0);
        self
    }
}

fn at(positions: &[usize]) -> Positions {
    Positions(positions.to_vec())
}

/// A stream that hands out one byte per read or chunk; the metadata of each
/// byte is its position.
struct Numbered<'a> {
    data: &'a [u8],
    position: usize,
}

family_receiver!(impl ['a] for Numbered<'a>);

impl Read for Numbered<'_> {
    type Error = !;
    type Metadata = Positions;
    fn poll_read<'v, O: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        out: &mut O,
    ) -> Poll<Result<Option<ReadSegment<Positions>>, !>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        let Some((&byte, rest)) = this.data.split_first().filter(|_| out.has_remaining_mut())
        else {
            return Poll::Ready(Ok(None));
        };
        out.put_u8(byte);
        this.data = rest;
        let metadata = Positions(vec![this.position]);
        this.position += 1;
        Poll::Ready(Ok(Some(ReadSegment {
            count: NonZeroUsize::MIN,
            metadata,
        })))
    }
}

impl<'a> ReadChunk for Numbered<'a> {
    type Chunk = &'a [u8];
    fn poll_read_chunk<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        _: NonZeroUsize,
    ) -> Poll<Result<Option<ChunkSegment<&'a [u8], Positions>>, !>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        if this.data.is_empty() {
            return Poll::Ready(Ok(None));
        }
        let (chunk, rest) = this.data.split_at(1);
        this.data = rest;
        let metadata = Positions(vec![this.position]);
        this.position += 1;
        Poll::Ready(Ok(Some(ChunkSegment { chunk, metadata })))
    }
}

fn numbered(data: &[u8]) -> Numbered<'_> {
    Numbered { data, position: 0 }
}

fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    nitori_call::__private::run_sync(future)
}

const LIMITS: EncoderStreamLimits = EncoderStreamLimits {
    max_wire_len: 64,
    max_decoded_len: 64,
};

fn int(value: u64) -> PrefixedField {
    PrefixedField::shortest(PrefixedInt::from(value))
}

/// The next instruction of `stream` with the metadata of its octets.
fn next(stream: &mut EncoderStream<Numbered<'_>>) -> Option<E<Positions>> {
    run(stream.next_instruction()).unwrap()
}

fn numbered_field<V>(value: V, positions: &[usize]) -> Value<V, Positions> {
    Value {
        value,
        metadata: at(positions),
    }
}

#[test]
fn an_integer_instruction_has_the_metadata_of_its_octets() {
    // Set Dynamic Table Capacity 220 (three octets), Duplicate 1, Duplicate
    // 31 (two octets) and Set Dynamic Table Capacity 0.
    let wire = &[0x3f, 0xbd, 0x01, 0x01, 0x1f, 0x00, 0x20][..];
    let mut stream = EncoderStream::new(numbered(wire), LIMITS);
    assert_eq!(
        next(&mut stream),
        Some(E::SetDynamicTableCapacity(SetDynamicTableCapacity {
            capacity: numbered_field(int(220), &[0, 1, 2]),
        })),
    );
    assert_eq!(
        next(&mut stream),
        Some(E::Duplicate(Duplicate {
            index: numbered_field(int(1), &[3])
        })),
    );
    assert_eq!(
        next(&mut stream),
        Some(E::Duplicate(Duplicate {
            index: numbered_field(int(31), &[4, 5])
        })),
    );
    assert_eq!(
        next(&mut stream),
        Some(E::SetDynamicTableCapacity(SetDynamicTableCapacity {
            capacity: numbered_field(int(0), &[6]),
        })),
    );
    assert!(next(&mut stream).is_none());
}

#[test]
fn each_field_of_an_insertion_has_the_metadata_of_its_octets() {
    // A relative index of 64 (two octets), then the value "xy" with its
    // length, and Set Dynamic Table Capacity 0.
    let wire = &[0xbf, 0x01, 0x02, b'x', b'y', 0x20][..];
    let mut stream = EncoderStream::new(numbered(wire), LIMITS);
    let Some(E::InsertWithNameReference(InsertWithNameReference {
        name: NameReference::Relative { index },
        value,
    })) = next(&mut stream)
    else {
        panic!("a reference to a dynamic entry");
    };
    assert_eq!(index, numbered_field(int(64), &[0, 1]));
    assert_eq!(octets(&value), b"xy");
    assert_eq!(value.metadata, at(&[2, 3, 4]));
    assert_eq!(
        next(&mut stream),
        Some(E::SetDynamicTableCapacity(SetDynamicTableCapacity {
            capacity: numbered_field(int(0), &[5]),
        })),
    );
    // The name "ab" (raw), the value "c" (raw).
    let wire = &[0x42, b'a', b'b', 0x01, b'c'][..];
    let mut stream = EncoderStream::new(numbered(wire), LIMITS);
    let Some(E::InsertWithLiteralName(InsertWithLiteralName { name, value })) = next(&mut stream)
    else {
        panic!("a literal name");
    };
    assert_eq!((octets(&name), octets(&value)), (&b"ab"[..], &b"c"[..]));
    assert_eq!(name.metadata, at(&[0, 1, 2]));
    assert_eq!(value.metadata, at(&[3, 4]));
}

#[test]
fn a_huffman_value_has_the_metadata_of_the_octets_it_was_decoded_from() {
    // A static name reference to :authority, then the value
    // "www.example.com" as a Huffman literal of 12 octets (RFC 7541 C.4.1).
    let wire = &[
        0xc0, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    ][..];
    let mut stream = EncoderStream::new(numbered(wire), LIMITS);
    let Some(E::InsertWithNameReference(InsertWithNameReference {
        name: NameReference::Static { index },
        value,
    })) = next(&mut stream)
    else {
        panic!("a static name reference");
    };
    assert_eq!(index.metadata, at(&[0]));
    assert_eq!(octets(&value), b"www.example.com");
    assert_eq!(value.metadata, at(&(1..14).collect::<Vec<_>>()));
}

#[test]
fn a_decoder_instruction_has_the_metadata_of_its_octets() {
    // Section acknowledgment of stream 4, Insert Count Increment 5, and the
    // cancellation of stream 64 (two octets).
    let wire = [0x84, 0x05, 0x7f, 0x01];
    let mut stream = DecoderStream::new(numbered(&wire), DecoderStreamLimits { max_wire_len: 8 });
    let mut seen = Vec::new();
    while let Some(read) = run(stream.next_instruction::<Positions, _>()).unwrap() {
        seen.push(read);
    }
    let id = |id| PrefixedField::shortest(StreamId::try_from(id).unwrap());
    assert_eq!(
        seen,
        [
            D::SectionAcknowledgment(SectionAcknowledgment {
                stream_id: numbered_field(id(4), &[0]),
            }),
            D::InsertCountIncrement(InsertCountIncrement {
                increment: numbered_field(
                    PrefixedField::shortest(Increment::new(core::num::NonZeroU64::new(5).unwrap())),
                    &[1],
                ),
            }),
            D::StreamCancellation(StreamCancellation {
                stream_id: numbered_field(id(64), &[2, 3]),
            }),
        ],
    );
}

#[test]
fn an_instruction_read_without_metadata_is_the_same() {
    let wire = [0xbf, 0x01, 0x02, b'x', b'y', 0x20];
    let mut input = &wire[..];
    let mut stream = EncoderStream::new(&mut input, LIMITS);
    let read: E = run(stream.next_instruction()).unwrap().unwrap();
    let E::InsertWithNameReference(InsertWithNameReference {
        name: NameReference::Relative { index },
        value,
    }) = read
    else {
        panic!("a reference to a dynamic entry");
    };
    assert_eq!(index, plain(int(64)));
    assert_eq!(octets(&value), b"xy");
    assert_eq!(input, [0x20]);
}

/// What a sink counts of the writes it accepts.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Writes(u32);

impl Combine for Writes {
    fn combine(self, next: Self) -> Self {
        Self(self.0 + next.0)
    }
}

/// A sink that accepts one byte at a time and reports one write for each.
#[derive(Default)]
struct Tally<O = ()> {
    bytes: Vec<u8>,
    options: Vec<O>,
}

family_receiver!(impl [O] for Tally<O>);

impl<O: Copy + Unpin> Write<O> for Tally<O> {
    type Error = !;
    type Report = Writes;
    fn poll_write<'v, B: Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        input: &mut B,
        options: &O,
    ) -> Poll<Result<Option<WriteSegment<Writes>>, !>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        if !input.has_remaining() {
            return Poll::Ready(Ok(None));
        }
        this.bytes.push(input.get_u8());
        this.options.push(*options);
        Poll::Ready(Ok(Some(WriteSegment {
            count: NonZeroUsize::MIN,
            report: Writes(1),
        })))
    }
}

#[test]
fn a_decoder_instruction_is_written_with_its_field_options_and_report() {
    let mut sink = Tally::<u8>::default();
    let mut stream = DecoderStream::new(&mut sink, DecoderStreamLimits { max_wire_len: 8 });
    let cancellation = StreamCancellation {
        stream_id: Value {
            value: PrefixedField::shortest(StreamId::try_from(64).unwrap()),
            metadata: 7,
        },
    };
    let report = run(stream.write_instruction(cancellation)).unwrap();
    assert_eq!(report, Writes(2));
    assert_eq!(sink.bytes, [0x7f, 0x01]);
    assert_eq!(sink.options, [7, 7]);
}

#[test]
fn an_encoder_instruction_is_written_with_the_report_of_all_of_its_octets() {
    type Made = EncoderInstruction<&'static [u8], &'static [u8]>;
    let mut sink = Tally::default();
    let mut stream = EncoderStream::new(&mut sink, LIMITS);
    let mut write = |instruction: Made| run(stream.write_instruction(instruction)).unwrap();
    let output = |head, name, value| EncoderInstructionOutput { head, name, value };
    assert_eq!(
        write(Made::SetDynamicTableCapacity(SetDynamicTableCapacity {
            capacity: plain(int(220))
        })),
        output(Writes(3), None, None)
    );
    assert_eq!(
        write(Made::Duplicate(Duplicate {
            index: plain(int(31))
        })),
        output(Writes(2), None, None)
    );
    // The head report covers the reference and value length; the raw value
    // writes its octets itself and reports them separately.
    let static_name = NameReference::Static {
        index: plain(PrefixedField::shortest(Index::try_from(1).unwrap())),
    };
    assert_eq!(
        write(Made::InsertWithNameReference(InsertWithNameReference {
            name: static_name,
            value: plain(raw(&b"xy"[..])),
        })),
        output(Writes(2), None, Some(Writes(2)))
    );
    // The head report covers both lengths and the Huffman code; the raw name
    // reports its own payload.
    assert_eq!(
        write(Made::InsertWithLiteralName(InsertWithLiteralName {
            name: plain(raw(&b"ab"[..])),
            value: plain(huffman(&b"a"[..])),
        })),
        output(Writes(3), Some(Writes(2)), None)
    );
    assert_eq!(sink.bytes, b"\x3f\xbd\x01\x1f\x00\xc1\x02xy\x42ab\x81\x1f");
}

/// `value` with the options it is written with.
fn with<V>(value: V, options: u8) -> Value<V, u8> {
    Value {
        value,
        metadata: options,
    }
}

#[test]
fn every_encoder_instruction_writes_each_field_with_its_own_options() {
    type Made = EncoderInstruction<&'static [u8], &'static [u8], u8>;
    let mut sink = Tally::<u8>::default();
    let mut stream = EncoderStream::new(&mut sink, LIMITS);
    let mut write = |instruction: Made| run(stream.write_instruction(instruction)).unwrap();
    write(Made::SetDynamicTableCapacity(SetDynamicTableCapacity {
        capacity: with(int(220), 6),
    }));
    write(Made::Duplicate(Duplicate {
        index: with(int(31), 8),
    }));
    // The name's options cover the first octet of a literal name and its
    // payload; the value's options cover its own prefix and its Huffman
    // code.
    write(Made::InsertWithLiteralName(InsertWithLiteralName {
        name: with(raw(&b"ab"[..]), 3),
        value: with(huffman(&b"a"[..]), 5),
    }));
    assert_eq!(sink.bytes, b"\x3f\xbd\x01\x1f\x00\x42ab\x81\x1f");
    assert_eq!(sink.options, [6, 6, 6, 8, 8, 3, 3, 3, 5, 5]);
}

#[test]
fn every_decoder_instruction_writes_its_field_with_its_own_options() {
    let mut sink = Tally::<u8>::default();
    let mut stream = DecoderStream::new(&mut sink, DecoderStreamLimits { max_wire_len: 8 });
    let mut write = |instruction: D<u8>| run(stream.write_instruction(instruction)).unwrap();
    write(D::SectionAcknowledgment(SectionAcknowledgment {
        stream_id: with(PrefixedField::shortest(StreamId::try_from(64).unwrap()), 2),
    }));
    write(D::InsertCountIncrement(InsertCountIncrement {
        increment: with(
            PrefixedField::shortest(Increment::try_from(PrefixedInt::from(1u8)).unwrap()),
            4,
        ),
    }));
    assert_eq!(sink.bytes, [0xc0, 0x01]);
    assert_eq!(sink.options, [2, 4]);
}

impl AtEnd for Numbered<'_> {
    type RemainderError = !;
    fn poll_at_end<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<bool, !>>
    where
        Self: 'v,
    {
        Poll::Ready(Ok(host.get_pin_mut().get_mut().data.is_empty()))
    }
}

impl ExactLen for Numbered<'_> {
    type Length = usize;
    fn poll_remaining_len<'v>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<usize, !>>
    where
        Self: 'v,
    {
        Poll::Ready(Ok(host.get_pin_mut().get_mut().data.len()))
    }
}

#[call(sync)]
async fn write_field_options<F, G>(
    source: &mut impl ReceiverAccess<Family = F>,
    sink: &mut impl ReceiverAccess<Family = G>,
) where
    F: ReadChunk<Metadata = Positions, Error = !> + ExactLen<Length = usize, RemainderError = !>,
    G: Write<u8, Error = !, Report = Writes>,
{
    let mut stream = EncoderStream::new(sink, LIMITS);
    let instruction = InsertWithNameReference {
        name: NameReference::Static {
            index: Value {
                value: PrefixedField::shortest(Index::try_from(1).unwrap()),
                metadata: 4,
            },
        },
        value: Value {
            value: lit(Chunks {
                source,
                chunk_maximum: NonZeroUsize::new(2).unwrap(),
            })
            .await,
            metadata: 9,
        },
    };
    assert_eq!(
        stream.write_instruction(instruction).await.unwrap(),
        EncoderInstructionOutput {
            head: Writes(2),
            name: None,
            value: Some(CopyTotal {
                count: 2,
                metadata: at(&[0, 1]),
                report: Writes(2),
            }),
        },
    );
}

#[test]
fn each_field_supplies_its_options_including_the_raw_payload() {
    let mut source = numbered(b"xy");
    let mut sink = Tally::<u8>::default();
    (&mut source, &mut sink).sync_write_field_options_unpin();
    assert_eq!(sink.bytes, b"\xc1\x02xy");
    assert_eq!(sink.options, [4, 9, 9, 9]);
}

/// A source that claims the length `claimed` and writes as its wrapped
/// source does.
struct Claims<S> {
    claimed: u64,
    inner: S,
}

impl<S> EncodedLen for Claims<S> {
    type Length = u64;
    type LengthError = !;
    async fn encoded_len(&mut self) -> Result<u64, !> {
        Ok(self.known_len())
    }
}

impl<S> KnownLen for Claims<S> {
    fn known_len(&self) -> u64 {
        self.claimed
    }
}

impl<K, S, O, E> EncodeOn<K> for Claims<S>
where
    K: nitori_call::ReceiverAccess,
    S: for<'a> EncodeInto<&'a mut K, Output = O, Error = E>,
{
    type Output = O;
    type Error = E;
    async fn encode_on(self, sink: &mut K) -> Result<O, E> {
        self.inner.encode_into(sink).await
    }
}

fn filled<S>(source: S) -> Fill<S> {
    Fill {
        source,
        chunk_maximum: NonZeroUsize::new(2).unwrap(),
    }
}

fn buffered<S>(source: S) -> Buffered<S, [u8; 2]> {
    Buffered {
        source,
        buffer: [0; 2],
    }
}

/// A raw literal of a source that tells its length.
async fn lit<S: EncodedLen<Length: Widen<u128>, LengthError: core::fmt::Debug>>(
    source: S,
) -> StringLiteral<S, &'static [u8]> {
    StringLiteral::raw_async(source).await.unwrap()
}

fn copied<R>(count: u64, report: R) -> CopyTotal<(), R> {
    CopyTotal {
        count,
        metadata: (),
        report,
    }
}

type Slice = Direct<&'static [u8]>;

/// Lends two slice sources with the same access type so both raw literals
/// can appear in one instruction.
enum WritePayloads {
    Chunks,
    Fill,
    Buffered,
    OverlongFill,
    OverlongBuffer,
}

impl Operation<(Slice, Slice)> for WritePayloads {
    type Output = Vec<u8>;
    type Yield = !;
}

impl<'s> Start<'s, (ReceiverSlot<'s, Slice>, ReceiverSlot<'s, Slice>)> for WritePayloads {
    type Fut = impl Future<Output = Vec<u8>>;

    fn start(
        self,
        (name, value): (ReceiverSlot<'s, Slice>, ReceiverSlot<'s, Slice>),
        _: Emitter<'s, !>,
    ) -> Self::Fut {
        async move {
            match self {
                Self::Chunks => {
                    let mut stream = EncoderStream::new(Tally::<()>::default(), LIMITS);
                    let maximum = NonZeroUsize::new(2).unwrap();
                    let instruction = InsertWithLiteralName {
                        name: plain(
                            lit(Chunks {
                                source: name,
                                chunk_maximum: maximum,
                            })
                            .await,
                        ),
                        value: plain(
                            lit(Chunks {
                                source: value,
                                chunk_maximum: maximum,
                            })
                            .await,
                        ),
                    };
                    assert_eq!(
                        stream.write_instruction(instruction).await.unwrap(),
                        EncoderInstructionOutput {
                            head: Writes(2),
                            name: Some(copied(3, Writes(3))),
                            value: Some(copied(2, Writes(2))),
                        },
                    );
                    stream.into_io().bytes
                }
                Self::Fill => {
                    let mut stream = EncoderStream::new(Vec::new(), LIMITS);
                    let instruction = InsertWithLiteralName {
                        name: plain(lit(filled(name)).await),
                        value: plain(lit(filled(value)).await),
                    };
                    assert_eq!(
                        stream.write_instruction(instruction).await.unwrap(),
                        EncoderInstructionOutput {
                            head: (),
                            name: Some(copied(3, ())),
                            value: Some(copied(2, ())),
                        },
                    );
                    stream.into_io()
                }
                Self::Buffered => {
                    let mut stream = EncoderStream::new(Vec::new(), LIMITS);
                    let instruction = InsertWithLiteralName {
                        name: plain(lit(buffered(name)).await),
                        value: plain(lit(buffered(value)).await),
                    };
                    assert_eq!(
                        stream.write_instruction(instruction).await.unwrap(),
                        EncoderInstructionOutput {
                            head: (),
                            name: Some(copied(3, ())),
                            value: Some(copied(2, ())),
                        },
                    );
                    stream.into_io()
                }
                Self::OverlongFill => {
                    let mut stream = EncoderStream::new(Vec::new(), LIMITS);
                    let instruction = InsertWithLiteralName {
                        name: plain(raw::<_, &[u8]>(Claims {
                            claimed: 2,
                            inner: filled(name),
                        })),
                        value: plain(raw(Claims {
                            claimed: 1,
                            inner: filled(value),
                        })),
                    };
                    assert!(matches!(
                        stream.write_instruction(instruction).await,
                        Err(EncodeEncoderInstructionError::Payload { .. })
                    ));
                    // The stream is left inside the instruction.
                    assert!(matches!(
                        stream
                            .write_instruction(Duplicate {
                                index: plain(int(0))
                            })
                            .await,
                        Err(EncodeEncoderInstructionError::Interrupted)
                    ));
                    stream.into_io()
                }
                Self::OverlongBuffer => {
                    let mut stream = EncoderStream::new(Vec::new(), LIMITS);
                    let instruction = InsertWithNameReference {
                        name: NameReference::Relative {
                            index: plain(int(0)),
                        },
                        value: plain(raw::<_, &[u8]>(Claims {
                            claimed: 2,
                            inner: buffered(value),
                        })),
                    };
                    assert!(matches!(
                        stream.write_instruction(instruction).await,
                        Err(EncodeEncoderInstructionError::Payload { .. })
                    ));
                    stream.into_io()
                }
            }
        }
    }
}

fn write_payloads(operation: WritePayloads, name: &'static [u8], value: &'static [u8]) -> Vec<u8> {
    run(CallExecutor::execute(
        Pin::new(&mut (name, value)),
        operation,
    ))
}

#[test]
fn a_raw_literal_from_a_source_gives_the_output_of_its_copy() {
    assert_eq!(
        write_payloads(WritePayloads::Chunks, b"abc", b"xy"),
        b"\x43abc\x02xy"
    );
}

#[test]
fn a_raw_literal_from_a_fill_or_a_buffer_gives_the_output_of_its_copy() {
    assert_eq!(
        write_payloads(WritePayloads::Fill, b"abc", b"xy"),
        b"\x43abc\x02xy"
    );
    assert_eq!(
        write_payloads(WritePayloads::Buffered, b"abc", b"xy"),
        b"\x43abc\x02xy"
    );
}

#[test]
fn a_raw_literal_from_a_fill_or_a_buffer_longer_than_its_length_stops_at_it() {
    assert_eq!(
        write_payloads(WritePayloads::OverlongFill, b"abcd", b"x"),
        b"\x42ab"
    );
    assert_eq!(
        write_payloads(WritePayloads::OverlongBuffer, b"", b"xyz"),
        b"\x80\x02xy"
    );
}
