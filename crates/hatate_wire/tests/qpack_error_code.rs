#![feature(impl_trait_in_assoc_type)]
//! The codes of the failures to read QPACK instructions (RFC 9204 §6): an
//! instruction that cannot be interpreted is QPACK_ENCODER_STREAM_ERROR on
//! the encoder stream and QPACK_DECODER_STREAM_ERROR on the decoder stream;
//! a failure of the stream is the stream's own code, and the end of a
//! critical stream is H3_CLOSED_CRITICAL_STREAM; a limit of the caller's
//! choice, an abandoned stream and the end of a stream that is not critical
//! have no code. Each is read on the streams of hatate_qpack, which are not
//! critical, and on the QPACK streams of hatate_wire_qpack, which are. The
//! limits of the critical encoder stream are those of the table capacity
//! this endpoint allows, which the peer's encoder may not exceed: an
//! insertion beyond them is QPACK_ENCODER_STREAM_ERROR (RFC 9204 §3.2.2).
mod common;

use common::{Collected, run, table_capacity};
use hatate_qpack::{
    decoder_instruction::{
        DecodeDecoderInstructionError as Decoder, DecoderStream, DecoderStreamLimits,
    },
    encoder_instruction::{
        DecodeEncoderInstructionError as Encoder, DecodeLiteralError as Literal, EncoderStream,
        EncoderStreamLimits,
    },
    huffman::DecodeError as Huffman,
    instruction::{NumberError as Number, OctetError as Octet},
    integer::ReadError as Integer,
};
use hatate_wire::error_code::{ErrorCode, ErrorCodeOf};
use hatate_wire_qpack::{
    QpackErrorCode,
    stream::{
        CriticalStreamError, DecodeQpackEncoderInstructionError, QpackDecoderStream,
        QpackEncoderStream,
    },
};
use nitori_io::calls::ReadArrayError;

fn encoder_error() -> Option<ErrorCode> {
    Some(QpackErrorCode::EncoderStreamError.into())
}

fn decoder_error() -> Option<ErrorCode> {
    Some(QpackErrorCode::DecoderStreamError.into())
}

fn closed() -> Option<ErrorCode> {
    Some(ErrorCode::H3_CLOSED_CRITICAL_STREAM)
}

type Critical = CriticalStreamError<!>;

/// Reads every instruction of a stream that is not critical within
/// `max_wire` and `max_decoded`, until the stream ends or fails.
fn encoder_plain(wire: &[u8], max_wire: usize, max_decoded: usize) -> Result<(), Encoder<!>> {
    let mut reader = EncoderStream::new(
        wire,
        EncoderStreamLimits {
            max_wire_len: max_wire,
            max_decoded_len: max_decoded,
        },
    );
    loop {
        match run(reader.next_instruction::<Collected, Vec<u8>, (), _>()).0 {
            Ok(Some(_)) => {}
            Ok(None) => break Ok(()),
            Err(error) => break Err(error),
        }
    }
}

/// Reads every instruction of a critical encoder stream within the limits
/// of a table of `capacity` octets, until the stream fails.
fn encoder_critical(wire: &[u8], capacity: u64) -> DecodeQpackEncoderInstructionError<Critical> {
    let mut reader = QpackEncoderStream::new(wire);
    reader.set_max_table_capacity(table_capacity(capacity));
    loop {
        if let Err(error) = run(reader.next_instruction::<Collected, Vec<u8>, (), _>()).0 {
            break error;
        }
    }
}

fn decoder_plain(wire: &[u8], max_wire: usize) -> Result<(), Decoder<!>> {
    let mut reader = DecoderStream::new(
        wire,
        DecoderStreamLimits {
            max_wire_len: max_wire,
        },
    );
    loop {
        match run(reader.next_instruction()).0 {
            Ok(Some(_)) => {}
            Ok(None) => break Ok(()),
            Err(error) => break Err(error),
        }
    }
}

fn decoder_critical(wire: &[u8], max_wire: usize) -> Decoder<Critical> {
    let mut reader = QpackDecoderStream::new(wire);
    reader.set_limits(DecoderStreamLimits {
        max_wire_len: max_wire,
    });
    loop {
        if let Err(error) = run(reader.next_instruction()).0 {
            break error;
        }
    }
}

/// An integer of a prefix of `first` that goes on for eleven continuation
/// bytes, which no integer of QPACK does.
fn endless(first: u8) -> Vec<u8> {
    let mut wire = vec![first];
    wire.extend([0xff; 11]);
    wire.push(0x00);
    wire
}

// Check the wire action before looking through the critical stream wrapper.
// Match the very same typed cause on both streams, even when their codes differ.
macro_rules! check_encoder {
    ($wire:expr, $capacity:expr, $plain_code:expr, $cause:pat $(if $guard:expr)?) => {{
        let wire = &$wire[..];
        let capacity = $capacity;
        let limits = EncoderStreamLimits::for_table_capacity(table_capacity(capacity).value().get());
        let plain = encoder_plain(wire, limits.max_wire_len, limits.max_decoded_len).unwrap_err();
        let critical = encoder_critical(wire, capacity);
        assert_eq!(plain.error_code(), $plain_code, "{wire:?}");
        assert_eq!(critical.error_code(), encoder_error(), "{wire:?}");
        assert!(matches!(&plain, $cause $(if $guard)?), "{plain:?}");
        assert!(matches!(critical.instruction_error(), $cause $(if $guard)?), "{critical:?}");
    }};
}

#[test]
fn an_instruction_that_cannot_be_interpreted_is_an_encoder_stream_error() {
    check_encoder!(
        endless(0x3f),
        96,
        encoder_error(),
        Encoder::Capacity {
            source: Number::Integer {
                source: Integer::Overflow
            }
        }
    );
    check_encoder!(
        endless(0xff),
        96,
        encoder_error(),
        Encoder::NameIndex {
            source: Number::Integer {
                source: Integer::Overflow
            }
        }
    );
    check_encoder!([0xff, 0x25, 0x00], 96, encoder_error(),
        Encoder::StaticName { source } if source.index() == 100);

    // A bad name may end with or without another byte for the value.
    for (wire, expected) in [
        (
            &[0x64, 0xff, 0xff, 0xff, 0xff, 0x00][..],
            Huffman::EndOfString,
        ),
        (&[0x62, 0x1f, 0xff, 0x00], Huffman::ExcessPadding),
        (&[0x61, 0x18, 0x00], Huffman::InvalidPadding),
        (&[0x61, 0x18], Huffman::InvalidPadding),
        (&[0x62, 0x1f, 0xff], Huffman::ExcessPadding),
    ] {
        check_encoder!(wire, 96, encoder_error(),
            Encoder::Name { source: Literal::Huffman { source } } if source == &expected);
    }
    for (wire, expected) in [
        (
            &[0xc1, 0x84, 0xff, 0xff, 0xff, 0xff][..],
            Huffman::EndOfString,
        ),
        (&[0x41, b'x', 0x81, 0x18], Huffman::InvalidPadding),
        (&[0x41, b'x', 0x82, 0x1f, 0xff], Huffman::ExcessPadding),
    ] {
        check_encoder!(wire, 96, encoder_error(),
            Encoder::Value { source: Literal::Huffman { source } } if source == &expected);
    }
}

#[test]
fn a_limit_of_the_callers_choice_has_no_code_on_the_encoder_stream() {
    for (limit, required) in [(1, 2), (2, 3)] {
        let error = encoder_plain(&[0x3f, 0xbd, 0x01], limit, 64).unwrap_err();
        assert_eq!(error.error_code(), None);
        assert!(matches!(error, Encoder::Capacity {
            source: Number::Continuation { source: Octet::WireLimit { source } }
        } if (source.required(), source.limit()) == (required, limit)));
    }
    let error = encoder_plain(b"\x45abcde\x00", 64, 2).unwrap_err();
    assert_eq!(error.error_code(), None);
    assert!(matches!(error, Encoder::Name {
        source: Literal::DecodedLength { source }
    } if (source.length(), source.remaining()) == (5, 2)));
}

#[test]
fn an_insertion_beyond_the_table_capacity_is_an_encoder_stream_error_on_the_critical_stream() {
    check_encoder!([0x41, b'x', 0x00], 0, None,
        Encoder::Name { source: Literal::DecodedLength { source } }
        if (source.length(), source.remaining()) == (1, 0));
    check_encoder!(
        [0x61, 0x1f, 0x00],
        0,
        None,
        Encoder::Name {
            source: Literal::Huffman {
                source: Huffman::OutputTooLong { limit: 0 }
            }
        }
    );
    // The least possible size exceeds the wire limit before the final digit.
    check_encoder!([0xc1, 0x7f, 0x49], 0, None,
        Encoder::Value { source: Literal::WireLimit { source } }
        if (source.required(), source.limit()) == (130, 22));
    check_encoder!([0x5f, 0xff], 0, None,
        Encoder::Name { source: Literal::WireLimit { source } }
        if (source.required(), source.limit()) == (34, 22));
    // A capacity that leaves room for the raw name admits it.
    assert_encoder_boundary(encoder_critical(&[0x41, b'x', 0x00], 33));
}

fn assert_closed_octet(error: &Octet<Critical>) {
    assert!(matches!(
        error,
        Octet::Read {
            source: ReadArrayError::Receiver {
                source: Critical::Closed,
                completed: 0
            }
        }
    ));
}

fn assert_integer_end(plain: Number<!>, critical: &Number<Critical>) {
    let Number::Continuation {
        source: Octet::Read {
            source: ReadArrayError::Incomplete { source },
        },
    } = plain
    else {
        panic!("{plain:?}")
    };
    assert_eq!((source.completed(), source.expected()), (0, 1));
    let Number::Continuation { source } = critical else {
        panic!("{critical:?}")
    };
    assert_closed_octet(source);
}

fn assert_encoder_boundary(error: DecodeQpackEncoderInstructionError<Critical>) {
    assert_eq!(error.error_code(), closed());
    let Encoder::Prefix { source } = error.instruction_error() else {
        panic!("{error:?}")
    };
    assert_closed_octet(source);
}

#[test]
fn the_end_of_the_encoder_stream_is_closed_if_critical_and_has_no_code_if_not() {
    for wire in [&[0x25, 0x01][..], &[]] {
        encoder_plain(wire, 300, 64).unwrap();
        assert_encoder_boundary(encoder_critical(wire, 96));
    }
    let plain = encoder_plain(&[0x3f], 300, 64).unwrap_err();
    let critical = encoder_critical(&[0x3f], 96);
    assert_eq!(plain.error_code(), None);
    assert_eq!(critical.error_code(), closed());
    let Encoder::Capacity { source } = plain else {
        panic!("{plain:?}")
    };
    let Encoder::Capacity { source: critical } = critical.instruction_error() else {
        panic!("{critical:?}")
    };
    assert_integer_end(source, critical);
    for (wire, name) in [
        (&[0x42, b'a'][..], true),
        (&[0x42, b'a', b'b', 0x02, b'x'], false),
        (&[0xc1, 0x02, b'x'], false),
        (&[0x62, 0x1f], true),
    ] {
        let plain = encoder_plain(wire, 300, 64).unwrap_err();
        let critical = encoder_critical(wire, 96);
        assert_eq!(plain.error_code(), None);
        assert_eq!(critical.error_code(), closed());
        let (Encoder::Name { source } | Encoder::Value { source }) = &plain else {
            panic!("{plain:?}")
        };
        assert_eq!(matches!(plain, Encoder::Name { .. }), name);
        assert!(matches!(source, Literal::Truncated { missing } if missing.get() == 1));
        assert_eq!(
            matches!(critical.instruction_error(), Encoder::Name { .. }),
            name
        );
        assert!(matches!(
            critical.instruction_error(),
            Encoder::Name {
                source: Literal::Read {
                    source: Critical::Closed
                }
            } | Encoder::Value {
                source: Literal::Read {
                    source: Critical::Closed
                }
            }
        ));
    }
}

#[test]
fn an_abandoned_encoder_stream_has_no_code() {
    let wire = [0xff, 0x25, 0x00, 0x20];
    let mut plain = EncoderStream::new(
        &wire[..],
        EncoderStreamLimits {
            max_wire_len: 64,
            max_decoded_len: 64,
        },
    );
    let first = run(plain.next_instruction::<Collected, Vec<u8>, (), _>())
        .0
        .unwrap_err();
    assert_eq!(first.error_code(), encoder_error());
    assert!(matches!(first, Encoder::StaticName { source } if source.index() == 100));
    let next = run(plain.next_instruction::<Collected, Vec<u8>, (), _>())
        .0
        .unwrap_err();
    assert_eq!(next.error_code(), None);
    assert!(matches!(next, Encoder::Interrupted));

    let mut critical = QpackEncoderStream::new(&wire[..]);
    critical.set_max_table_capacity(table_capacity(96));
    let first = run(critical.next_instruction::<Collected, Vec<u8>, (), _>())
        .0
        .unwrap_err();
    assert_eq!(first.error_code(), encoder_error());
    assert!(
        matches!(first.instruction_error(), Encoder::StaticName { source } if source.index() == 100)
    );
    let next = run(critical.next_instruction::<Collected, Vec<u8>, (), _>())
        .0
        .unwrap_err();
    assert_eq!(next.error_code(), None);
    assert!(matches!(next.instruction_error(), Encoder::Interrupted));
}

macro_rules! check_decoder {
    ($wire:expr, $limit:expr, $code:expr, $cause:pat $(if $guard:expr)?) => {{
        let wire = &$wire[..];
        let plain = decoder_plain(wire, $limit).unwrap_err();
        let critical = decoder_critical(wire, $limit);
        assert_eq!(plain.error_code(), $code);
        assert_eq!(critical.error_code(), $code);
        assert!(matches!(&plain, $cause $(if $guard)?), "{plain:?}");
        assert!(matches!(&critical, $cause $(if $guard)?), "{critical:?}");
    }};
}

#[test]
fn an_instruction_that_cannot_be_interpreted_is_a_decoder_stream_error() {
    let mut acknowledgment = Vec::new();
    hatate_qpack::integer::write::<7, _>(
        &mut acknowledgment,
        0x80,
        hatate_qpack::integer::PrefixedField::shortest(hatate_qpack::integer::PrefixedInt::from(
            1u64 << 62,
        )),
    )
    .unwrap();
    let mut cancellation = Vec::new();
    hatate_qpack::integer::write::<6, _>(
        &mut cancellation,
        0x40,
        hatate_qpack::integer::PrefixedField::shortest(hatate_qpack::integer::PrefixedInt::from(
            1u64 << 62,
        )),
    )
    .unwrap();
    check_decoder!([0x00], 16, decoder_error(), Decoder::ZeroIncrement);
    check_decoder!(acknowledgment, 16, decoder_error(),
        Decoder::AcknowledgmentStream { source } if source.value() == 1u64 << 62);
    check_decoder!(cancellation, 16, decoder_error(),
        Decoder::CancellationStream { source } if source.value() == 1u64 << 62);
    check_decoder!(
        endless(0x3f),
        16,
        decoder_error(),
        Decoder::IncrementNumber {
            source: Number::Integer {
                source: Integer::Overflow
            }
        }
    );
    check_decoder!(
        endless(0xff),
        16,
        decoder_error(),
        Decoder::AcknowledgmentNumber {
            source: Number::Integer {
                source: Integer::Overflow
            }
        }
    );
    check_decoder!(
        endless(0x7f),
        16,
        decoder_error(),
        Decoder::CancellationNumber {
            source: Number::Integer {
                source: Integer::Overflow
            }
        }
    );
}

#[test]
fn a_limit_the_end_and_an_abandoned_decoder_stream_are_not_interpretation_failures() {
    check_decoder!([0x3f, 0x00], 1, None,
        Decoder::IncrementNumber { source: Number::Continuation { source: Octet::WireLimit { source } } }
        if (source.required(), source.limit()) == (2, 1));
    for wire in [&[0x84][..], &[]] {
        decoder_plain(wire, 16).unwrap();
        let error = decoder_critical(wire, 16);
        assert_eq!(error.error_code(), closed());
        let Decoder::Prefix { source } = error else {
            panic!("{error:?}")
        };
        assert_closed_octet(&source);
    }
    for (wire, increment) in [(&[0x3f][..], true), (&[0x84, 0x7f, 0x80], false)] {
        let plain = decoder_plain(wire, 16).unwrap_err();
        let critical = decoder_critical(wire, 16);
        assert_eq!(plain.error_code(), None);
        assert_eq!(critical.error_code(), closed());
        match (increment, plain, critical) {
            (
                true,
                Decoder::IncrementNumber { source },
                Decoder::IncrementNumber { source: critical },
            )
            | (
                false,
                Decoder::CancellationNumber { source },
                Decoder::CancellationNumber { source: critical },
            ) => assert_integer_end(source, &critical),
            other => panic!("{other:?}"),
        }
    }
    let mut plain = DecoderStream::new(&[0x3f][..], DecoderStreamLimits { max_wire_len: 16 });
    let first = run(plain.next_instruction()).0.unwrap_err();
    assert_eq!(first.error_code(), None);
    assert!(matches!(
        first,
        Decoder::IncrementNumber {
            source: Number::Continuation { .. }
        }
    ));
    let next = run(plain.next_instruction()).0.unwrap_err();
    assert_eq!(next.error_code(), None);
    assert!(matches!(next, Decoder::Interrupted));
    let mut critical = QpackDecoderStream::new(&[0x00][..]);
    critical.set_limits(DecoderStreamLimits { max_wire_len: 16 });
    let first = run(critical.next_instruction()).0.unwrap_err();
    assert_eq!(first.error_code(), decoder_error());
    assert!(matches!(first, Decoder::ZeroIncrement));
    let next = run(critical.next_instruction()).0.unwrap_err();
    assert_eq!(next.error_code(), None);
    assert!(matches!(next, Decoder::Interrupted));
}
