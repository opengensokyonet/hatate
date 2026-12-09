#![feature(impl_trait_in_assoc_type)]
//! The QPACK streams of HTTP/3: the limits they read with, which start as
//! those of a peer without a dynamic table, and the metadata of each field.
mod common;

use bytes::BufMut;
use common::{Collected, table_capacity};
use core::{
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll},
};
use frunk_core::{HList, coproduct::Coproduct};
use hatate_qpack::{
    decoder_instruction::{DecoderInstruction, DecoderStreamLimits, StreamId},
    encoder_instruction::{
        DecodeEncoderInstructionError, DecodeLiteralError, EncoderInstruction, EncoderStreamLimits,
        NameReference,
    },
    integer::{PrefixedField, PrefixedInt},
};
use hatate_wire::{
    Part,
    stream::{
        ReceivedStream, class::ClientInitiatedUnidirectional, codec::ReceivedUnidirectionalStream,
        http3::Http3UnidirectionalStream,
    },
};
use hatate_wire_qpack::{
    QpackStreamType,
    stream::{QpackDecoderStream, QpackEncoderStream},
};
use nitori_call::{ReceiverAccess, call, family_receiver};
use nitori_codec::DecodeFrom;
use nitori_io::{ChunkSegment, Combine, Read, ReadChunk, ReadSegment};

fn run<T>(future: impl core::future::Future<Output = T>) -> T {
    nitori_call::__private::run_sync(future)
}

/// The positions in the stream of the bytes read, in the order merged.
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

fn int(value: u64) -> PrefixedField {
    PrefixedField::shortest(PrefixedInt::from(value))
}

#[test]
fn the_encoder_stream_starts_with_the_limits_of_a_table_of_no_capacity() {
    let mut stream = QpackEncoderStream::new(&b""[..]);
    assert_eq!(stream.limits(), EncoderStreamLimits::default());
    assert_eq!(stream.limits(), EncoderStreamLimits::for_table_capacity(0));
    stream.set_max_table_capacity(table_capacity(4096));
    assert_eq!(
        stream.limits(),
        EncoderStreamLimits::for_table_capacity(4096)
    );
}

#[test]
fn an_insertion_is_refused_before_the_settings_allow_a_table() {
    // A literal name of one octet, and a reference to a static name with a
    // value of one octet: each has a decoded octet more than the default
    // limit of none.
    let literal_name = [0x41, b'x', 0x00];
    let reference = [0xc1, 0x01, b'x'];
    let mut stream = QpackEncoderStream::new(&literal_name[..]);
    assert!(matches!(
        run(stream.next_instruction::<Collected, Vec<u8>, (), _>())
            .unwrap_err()
            .instruction_error(),
        DecodeEncoderInstructionError::Name {
            source: DecodeLiteralError::DecodedLength { .. }
        }
    ));
    let mut stream = QpackEncoderStream::new(&reference[..]);
    assert!(matches!(
        run(stream.next_instruction::<Collected, Vec<u8>, (), _>())
            .unwrap_err()
            .instruction_error(),
        DecodeEncoderInstructionError::Value {
            source: DecodeLiteralError::DecodedLength { .. }
        }
    ));
}

#[test]
fn the_limits_that_follow_from_the_settings_admit_the_insertion() {
    let literal_name = [0x41, b'x', 0x00];
    let reference = [0xc1, 0x01, b'x'];
    // A capacity of 33 leaves one decoded octet for the name and the value.
    let mut stream = QpackEncoderStream::new(&literal_name[..]);
    stream.set_max_table_capacity(table_capacity(33));
    let instruction = run(stream.next_instruction::<Collected, Vec<u8>, (), _>()).unwrap();
    let EncoderInstruction::InsertWithLiteralName(insertion) = instruction else {
        panic!("an insertion with a literal name");
    };
    assert_eq!(insertion.name.value.as_ref(), b"x");
    assert_eq!(insertion.value.value.as_ref(), b"");
    let mut stream = QpackEncoderStream::new(&reference[..]);
    stream.set_max_table_capacity(table_capacity(33));
    let instruction = run(stream.next_instruction::<Collected, Vec<u8>, (), _>()).unwrap();
    let EncoderInstruction::InsertWithNameReference(insertion) = instruction else {
        panic!("an insertion with a name reference");
    };
    assert_eq!(insertion.value.value.as_ref(), b"x");
}

#[test]
fn an_instruction_with_a_number_is_within_the_default_limits() {
    // Set Dynamic Table Capacity 220 takes three octets of the 22 that are
    // allowed.
    let wire = [0x3f, 0xbd, 0x01];
    let mut stream = QpackEncoderStream::new(&wire[..]);
    let instruction = run(stream.next_instruction::<Collected, Vec<u8>, (), _>()).unwrap();
    let EncoderInstruction::SetDynamicTableCapacity(setting) = instruction else {
        panic!("a table capacity");
    };
    assert_eq!(setting.capacity.value, int(220));
}

#[test]
fn the_encoder_stream_gives_the_metadata_of_each_instruction_field() {
    // Set Dynamic Table Capacity 220, then an insertion with a name
    // reference whose value header and value follow.
    let wire = [0x3f, 0xbd, 0x01, 0xc1, 0x01, b'x'];
    let mut stream = QpackEncoderStream::new(numbered(&wire));
    stream.set_max_table_capacity(table_capacity(100));
    let instruction = run(stream.next_instruction::<Collected, Vec<u8>, Positions, _>()).unwrap();
    let EncoderInstruction::SetDynamicTableCapacity(setting) = instruction else {
        panic!("a table capacity");
    };
    assert_eq!(setting.capacity.value, int(220));
    assert_eq!(setting.capacity.metadata, at(&[0, 1, 2]));
    let instruction = run(stream.next_instruction::<Collected, Vec<u8>, Positions, _>()).unwrap();
    let EncoderInstruction::InsertWithNameReference(insertion) = instruction else {
        panic!("an insertion with a name reference");
    };
    let NameReference::Static { index } = insertion.name else {
        panic!("a static name reference");
    };
    assert_eq!(index.metadata, at(&[3]));
    assert_eq!(insertion.value.metadata, at(&[4, 5]));
    assert_eq!(insertion.value.value.as_ref(), b"x");
    // The stream does not end: its end is a failure.
    assert!(run(stream.next_instruction::<Collected, Vec<u8>, Positions, _>()).is_err());
}

#[test]
fn the_decoder_stream_has_its_limit_and_gives_the_metadata_of_an_instruction() {
    let mut stream = QpackDecoderStream::new(&b""[..]);
    assert_eq!(stream.limits(), DecoderStreamLimits::default());
    stream.set_limits(DecoderStreamLimits { max_wire_len: 2 });
    assert_eq!(stream.limits(), DecoderStreamLimits { max_wire_len: 2 });

    // Section acknowledgment of stream 4, then the cancellation of stream 64
    // with two octets.
    let wire = [0x84, 0x7f, 0x01];
    let mut stream = QpackDecoderStream::new(numbered(&wire));
    let id = |id| PrefixedField::shortest(StreamId::try_from(id).unwrap());
    let first = run(stream.next_instruction::<Positions, _>()).unwrap();
    let DecoderInstruction::SectionAcknowledgment(acknowledgment) = first else {
        panic!("a section acknowledgment");
    };
    assert_eq!(acknowledgment.stream_id.value, id(4));
    assert_eq!(acknowledgment.stream_id.metadata, at(&[0]));
    let second = run(stream.next_instruction::<Positions, _>()).unwrap();
    let DecoderInstruction::StreamCancellation(cancellation) = second else {
        panic!("a stream cancellation");
    };
    assert_eq!(cancellation.stream_id.value, id(64));
    assert_eq!(cancellation.stream_id.metadata, at(&[1, 2]));
    // The stream does not end: its end is a failure.
    assert!(run(stream.next_instruction::<Positions, _>()).is_err());
}

#[test]
fn the_qpack_streams_read_from_the_wire_start_with_the_default_limits() {
    (&[0x02][..]).sync_check_qpack_stream_limits_unpin(QpackStreamType::Encoder);
    (&[0x03][..]).sync_check_qpack_stream_limits_unpin(QpackStreamType::Decoder);
}

#[call(sync)]
async fn check_qpack_stream_limits<F: Read<Metadata = (), Error = !>>(
    io: &mut impl ReceiverAccess<Family = F>,
    expected: QpackStreamType,
) {
    let start = ReceivedUnidirectionalStream::<
        HList![Part],
        ClientInitiatedUnidirectional,
        _,
        (),
    >::decode_from(io)
    .await
    .unwrap();
    let ReceivedStream::Known(known) = start.transpose() else {
        panic!("a known stream");
    };
    let Coproduct::Inl(http3) = known.transpose() else {
        panic!("an HTTP/3 stream");
    };
    match (expected, http3.transpose()) {
        (QpackStreamType::Encoder, Http3UnidirectionalStream::QpackEncoder(stream)) => {
            assert_eq!(
                stream.into_stream().limits(),
                EncoderStreamLimits::default()
            );
        }
        (QpackStreamType::Decoder, Http3UnidirectionalStream::QpackDecoder(stream)) => {
            assert_eq!(
                stream.into_stream().limits(),
                DecoderStreamLimits::default()
            );
        }
        _ => panic!("expected the QPACK {expected:?} stream"),
    }
}
