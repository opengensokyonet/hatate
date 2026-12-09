//! Encoder-instruction writes, limits and raw payloads.
use super::{
    Duplicate, E, EncoderStream, InsertWithLiteralName, InsertWithNameReference, NameReference,
    PrefixedField, SetDynamicTableCapacity, int, limits,
};
use crate::{
    common::{PausingSink, plain},
    support::{huffman, raw},
};
use core::fmt::Debug;
use hatate_qpack::{
    encoder_instruction::EncodeEncoderInstructionError as WriteError, integer::PrefixedInt,
    static_table, string_literal::WriteError as Literal,
};
use nitori_call::{ReceiverAccess, call};
use nitori_codec::{EncodeOn, EncodedLen, KnownLen};
use nitori_io::{
    Combine, Write,
    calls::{WriteAllError, WriteAllExt as _},
};

/// An instruction made in a test, of borrowed octets.
type Made = E<&'static [u8], &'static [u8]>;

/// Why writing an instruction made of borrowed octets to a sink whose
/// failures are `W` failed.
type Refused<W> = WriteError<W, WriteAllError<W>>;

type WriteResults<W> = Vec<Result<(), Refused<W>>>;

/// Writes each instruction to one stream within `wire` and `decoded`,
/// whatever each returns.
#[call(sync)]
async fn put_each<G: Write<(), Report = ()>>(
    output: &mut impl ReceiverAccess<Family = G>,
    instructions: Vec<Made>,
    wire: usize,
    decoded: usize,
) -> WriteResults<<G as Write<()>>::Error> {
    let mut writer = EncoderStream::new(output, limits(wire, decoded));
    let mut results = Vec::new();
    for instruction in instructions {
        results.push(writer.write_instruction(instruction).await.map(|_| ()));
    }
    results
}

fn static_name(index: u64) -> NameReference {
    NameReference::Static {
        index: plain(PrefixedField::shortest(
            static_table::Index::try_from(index).unwrap(),
        )),
    }
}

#[test]
fn written_instructions_match_appendix_b_and_check_their_limits_first() {
    let mut output = Vec::new();
    let results = output.sync_put_each_unpin(
        vec![
            E::SetDynamicTableCapacity(SetDynamicTableCapacity {
                capacity: plain(int(220)),
            }),
            // Too long for the wire limit of 17 below: nothing of it is
            // written.
            E::InsertWithNameReference(InsertWithNameReference {
                name: static_name(0),
                value: plain(raw(&b"www.example.com.."[..])),
            }),
            E::InsertWithNameReference(InsertWithNameReference {
                name: static_name(0),
                value: plain(raw(&b"www.example.com"[..])),
            }),
            E::InsertWithNameReference(InsertWithNameReference {
                name: NameReference::Relative {
                    index: plain(int(63)),
                },
                value: plain(raw(&b""[..])),
            }),
            E::Duplicate(Duplicate {
                index: plain(int(31)),
            }),
        ],
        17,
        15,
    );
    assert!(results[0].is_ok());
    assert!(matches!(
        &results[1],
        Err(WriteError::WireLimit { source }) if source.required() == 19 && source.limit() == 17
    ));
    assert!(results[2..].iter().all(Result::is_ok), "{results:?}");
    assert_eq!(
        output,
        b"\x3f\xbd\x01\xc0\x0fwww.example.com\xbf\x00\x00\x1f\x00"
    );
}

#[test]
fn the_decoded_limit_counts_both_literals_and_not_a_referenced_name() {
    let insertion = || {
        E::InsertWithLiteralName(InsertWithLiteralName {
            name: plain(raw(&b"color"[..])),
            value: plain(raw(&b"blue"[..])),
        })
    };
    let reference = E::InsertWithNameReference(InsertWithNameReference {
        name: static_name(0),
        value: plain(raw(&b"blue"[..])),
    });
    assert_eq!((insertion().decoded_len(), reference.decoded_len()), (9, 4));
    assert_eq!(insertion().wire_len(), 11);
    let mut output = Vec::new();
    let results = output.sync_put_each_unpin(
        vec![
            insertion(),
            reference,
            E::Duplicate(Duplicate {
                index: plain(int(0)),
            }),
        ],
        11,
        8,
    );
    assert!(matches!(
        &results[0],
        Err(WriteError::DecodedLength { source }) if source.length() == 9 && source.remaining() == 8
    ));
    // A refused instruction leaves the stream at the boundary.
    assert!(results[1].is_ok() && results[2].is_ok(), "{results:?}");
    assert_eq!(output, b"\xc0\x04blue\x00");
    let mut output = Vec::new();
    let results = output.sync_put_each_unpin(vec![insertion()], 10, 9);
    assert!(matches!(
        &results[0],
        Err(WriteError::WireLimit { source }) if source.required() == 11 && source.limit() == 10
    ));
    assert!(output.is_empty());
}

#[test]
fn huffman_literals_are_encoded_as_they_are_written() {
    const HOST: &[u8] = b"\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff";
    let insertion = |name: &'static [u8], value: &'static [u8]| {
        E::InsertWithLiteralName(InsertWithLiteralName {
            name: plain(huffman(name)),
            value: plain(huffman(value)),
        })
    };
    let mut output = Vec::new();
    let results = output.sync_put_each_unpin(
        vec![
            insertion(b"www.example.com", b"a"),
            E::Duplicate(Duplicate {
                index: plain(int(2)),
            }),
        ],
        usize::MAX,
        16,
    );
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    assert_eq!(output, [&[0x6c][..], HOST, &[0x81, 0x1f, 2]].concat());
    // The decoded octets, not the encoded ones, count toward the limit.
    let mut output = Vec::new();
    let results =
        output.sync_put_each_unpin(vec![insertion(b"www.example.com", b"a")], usize::MAX, 15);
    assert!(matches!(
        &results[0],
        Err(WriteError::DecodedLength { source }) if source.length() == 16
    ));
    assert!(output.is_empty());
    let mut output = Vec::new();
    let results = output.sync_put_each_unpin(
        vec![
            insertion(b"", b""),
            E::Duplicate(Duplicate {
                index: plain(int(2)),
            }),
        ],
        usize::MAX,
        0,
    );
    assert!(results.iter().all(Result::is_ok), "{results:?}");
    assert_eq!(output, [0x60, 0x80, 2]);
}

#[test]
fn a_field_without_an_encoding_in_its_position_is_refused_before_writing() {
    // 63 takes a continuation octet in a prefix of five or six bits; 31
    // takes one in a five-bit prefix and none in a seven-bit one, where its
    // padding has no encoding.
    let index = PrefixedField::new::<6>(PrefixedInt::from(63u8), 1).unwrap();
    let length_padded = raw::<_, &'static [u8]>(&[b'x'; 31][..])
        .with_length_padding::<5>(1)
        .unwrap();
    let mut output = Vec::new();
    let results = output.sync_put_each_unpin(
        vec![
            // The index of a name reference has six prefix bits: valid.
            E::InsertWithNameReference(InsertWithNameReference {
                name: NameReference::Relative {
                    index: plain(index),
                },
                value: plain(raw(&b""[..])),
            }),
            // The same field as a capacity, of five bits: valid too.
            E::SetDynamicTableCapacity(SetDynamicTableCapacity {
                capacity: plain(index),
            }),
            // A name length padded for five bits, moved to the value, of
            // seven bits, where 31 fits in the prefix.
            E::InsertWithLiteralName(InsertWithLiteralName {
                name: plain(raw(&b""[..])),
                value: plain(length_padded.clone()),
            }),
            E::InsertWithLiteralName(InsertWithLiteralName {
                name: plain(length_padded),
                value: plain(raw(&b""[..])),
            }),
        ],
        usize::MAX,
        usize::MAX,
    );
    assert!(results[0].is_ok() && results[1].is_ok(), "{results:?}");
    assert!(matches!(
        &results[2],
        Err(WriteError::Value {
            source: Literal::Padding { .. }
        })
    ));
    assert!(results[3].is_ok(), "{results:?}");
    let mut expected = vec![0xbf, 0x80, 0x00, 0x00, 0x3f, 0xa0, 0x00];
    expected.extend_from_slice(&[0x5f, 0x80, 0x00]);
    expected.extend_from_slice(&[b'x'; 31]);
    expected.push(0x00);
    assert_eq!(output, expected);
}

/// A raw payload that reports one length and writes another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Liar {
    claimed: u64,
    actual: &'static [u8],
}

impl EncodedLen for Liar {
    type Length = u64;
    type LengthError = !;
    async fn encoded_len(&mut self) -> Result<u64, !> {
        Ok(self.known_len())
    }
}

impl KnownLen for Liar {
    fn known_len(&self) -> u64 {
        self.claimed
    }
}

impl<K: ReceiverAccess<Family: Write<(), Report: Combine>>> EncodeOn<K> for Liar {
    type Output = <K::Family as Write<()>>::Report;
    type Error = WriteAllError<<K::Family as Write<()>>::Error>;
    async fn encode_on(self, sink: &mut K) -> Result<Self::Output, Self::Error> {
        sink.write_all(self.actual, ()).await
    }
}

#[test]
fn overlong_wire_length_is_rejected_before_writing_a_prefix() {
    use nitori_call::__private::run_sync;

    let insertion: InsertWithNameReference<Liar, &[u8]> = InsertWithNameReference {
        name: NameReference::Relative {
            index: plain(int(0)),
        },
        value: plain(raw(Liar {
            claimed: u64::MAX,
            actual: b"",
        })),
    };
    let expected =
        u128::from(u64::MAX) + insertion.value.value.length().encoded_len::<7>() as u128 + 1;
    assert_eq!(insertion.wire_len(), u64::MAX);

    let mut stream = EncoderStream::new(Vec::new(), limits(usize::MAX, usize::MAX));
    assert!(matches!(
        run_sync(stream.write_instruction(insertion)),
        Err(WriteError::WireLimit { source }) if source.required() == expected
    ));
    run_sync(stream.write_instruction(Duplicate {
        index: plain(int(0)),
    }))
    .unwrap();
    assert_eq!(stream.into_io(), b"\x00");
}

#[call(sync)]
async fn lie<G: Write<(), Report = ()>>(
    output: &mut impl ReceiverAccess<Family = G>,
    name: Liar,
) -> [bool; 2]
where
    <G as Write<()>>::Error: Debug,
{
    let mut writer = EncoderStream::new(output, limits(usize::MAX, usize::MAX));
    let insertion: E<Liar, &[u8]> = E::InsertWithLiteralName(InsertWithLiteralName {
        name: plain(raw(name)),
        value: plain(raw(Liar {
            claimed: 1,
            actual: b"v",
        })),
    });
    let short = matches!(
        writer.write_instruction(insertion).await,
        Err(WriteError::ShortName { source })
            if (source.length(), source.missing()) == (3, 1)
    );
    let long = matches!(
        writer
            .write_instruction(Duplicate {
                index: plain(int(0))
            })
            .await,
        Err(WriteError::Interrupted)
    );
    [short, long]
}

/// Writes an insertion whose raw value claims 3 octets and writes 2, and
/// then another instruction; whether the first failed with `ShortValue` and
/// the second with `Interrupted`.
#[call(sync)]
async fn lie_value<G: Write<(), Report = ()>>(
    output: &mut impl ReceiverAccess<Family = G>,
    literal_name: bool,
) -> [bool; 2]
where
    <G as Write<()>>::Error: Debug,
{
    let mut writer = EncoderStream::new(output, limits(usize::MAX, usize::MAX));
    let value = plain(raw(Liar {
        claimed: 3,
        actual: b"ab",
    }));
    let insertion: E<Liar, &[u8]> = if literal_name {
        E::InsertWithLiteralName(InsertWithLiteralName {
            name: plain(raw(Liar {
                claimed: 1,
                actual: b"k",
            })),
            value,
        })
    } else {
        E::InsertWithNameReference(InsertWithNameReference {
            name: static_name(0),
            value,
        })
    };
    let short = matches!(
        writer.write_instruction(insertion).await,
        Err(WriteError::ShortValue { source })
            if (source.length(), source.missing()) == (3, 1)
    );
    let interrupted = matches!(
        writer
            .write_instruction(Duplicate {
                index: plain(int(0))
            })
            .await,
        Err(WriteError::Interrupted)
    );
    [short, interrupted]
}

#[test]
fn a_raw_value_that_writes_fewer_octets_fails_the_instruction() {
    let mut output = Vec::new();
    assert_eq!(output.sync_lie_value_unpin(false), [true, true]);
    assert_eq!(output, b"\xc0\x03ab");
    let mut output = Vec::new();
    assert_eq!(output.sync_lie_value_unpin(true), [true, true]);
    assert_eq!(output, b"\x41k\x03ab");
}

#[call(sync)]
async fn overlong<G: Write<(), Report = ()>>(output: &mut impl ReceiverAccess<Family = G>) -> bool
where
    <G as Write<()>>::Error: Debug,
{
    let mut writer = EncoderStream::new(output, limits(usize::MAX, usize::MAX));
    // The value writes more than the instruction has left.
    let insertion: E<Liar, &[u8]> = E::InsertWithNameReference(InsertWithNameReference {
        name: static_name(0),
        value: plain(raw(Liar {
            claimed: 1,
            actual: b"vw",
        })),
    });
    matches!(
        writer.write_instruction(insertion).await,
        Err(WriteError::Payload {
            source: WriteAllError::WriteZero { .. }
        })
    )
}

#[call(sync)]
async fn overlong_name<G: Write<(), Report = ()>>(
    output: &mut impl ReceiverAccess<Family = G>,
) -> bool
where
    <G as Write<()>>::Error: Debug,
{
    let mut writer = EncoderStream::new(output, limits(usize::MAX, usize::MAX));
    // The name writes past its length what would read as the rest of an
    // insertion: a value of one octet.
    let insertion: E<Liar, &[u8]> = E::InsertWithLiteralName(InsertWithLiteralName {
        name: plain(raw(Liar {
            claimed: 3,
            actual: b"abc\x01x",
        })),
        value: plain(raw(Liar {
            claimed: 2,
            actual: b"zz",
        })),
    });
    matches!(
        writer.write_instruction(insertion).await,
        Err(WriteError::Payload {
            source: WriteAllError::WriteZero { .. }
        })
    )
}

#[test]
fn a_raw_name_that_writes_more_stops_at_its_own_length() {
    let mut output = Vec::new();
    assert!(output.sync_overlong_name_unpin());
    // Nothing of the name's excess reaches the stream.
    assert_eq!(output, b"\x43abc");
}

#[test]
fn a_raw_payload_that_writes_another_length_fails_the_instruction() {
    let mut output = Vec::new();
    assert_eq!(
        output.sync_lie_unpin(Liar {
            claimed: 3,
            actual: b"ab",
        }),
        [true, true]
    );
    assert_eq!(output, b"\x43ab");
    let mut output = Vec::new();
    assert!(output.sync_overlong_unpin());
    // The sink holds the instruction to its length.
    assert_eq!(output, b"\xc0\x01v");
}

#[test]
fn pending_writes_do_not_repeat_octets() {
    use core::{
        future::Future,
        pin::{Pin, pin},
        task::{Context, Poll, Waker},
    };
    use nitori_call::CallExecutor;
    let name = b"\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff";
    let mut sink = PausingSink::default();
    {
        let mut call = pin!(CallExecutor::execute(
            Pin::new(&mut sink),
            PutEach::new(
                vec![
                    E::InsertWithLiteralName(InsertWithLiteralName {
                        name: plain(huffman(&b"www.example.com"[..])),
                        value: plain(raw(&b"x"[..])),
                    }),
                    E::Duplicate(Duplicate {
                        index: plain(int(2))
                    }),
                ],
                usize::MAX,
                16,
            )
        ));
        let mut cx = Context::from_waker(Waker::noop());
        // One pending write per wire octet.
        for _ in 0..16 {
            assert!(call.as_mut().poll(&mut cx).is_pending());
        }
        let Poll::Ready(results) = call.as_mut().poll(&mut cx) else {
            panic!("the call did not finish");
        };
        assert!(results.iter().all(Result::is_ok), "{results:?}");
    }
    assert_eq!(sink.wire, [&[0x6c], &name[..], &[0x01, b'x', 2]].concat());
}
