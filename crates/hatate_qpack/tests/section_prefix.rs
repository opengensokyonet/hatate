#![feature(impl_trait_in_assoc_type)]
//! The prefix of a field section read from a byte source: the same from
//! memory and from a source that waits before each octet, whatever the
//! source gives or fails, and what a read dropped midway leaves.
mod common;

use bytes::BytesMut;
use common::{Flaky, Hiccup, Trickle};
use core::{
    future::{Future, poll_fn},
    pin::pin,
    task::{Context, Poll, Waker},
};
use hatate_qpack::{
    integer::{self, PrefixedField, PrefixedInt, ReadError},
    section::{DecodeSectionPrefixError, SectionPrefix},
};
use nitori_call::{ReceiverAccess, call};
use nitori_codec::DecodeFrom as _;
use nitori_io::{Read, calls::ReadArrayError, prelude::*};

/// Polls `future` to completion, which waits on a source that waits before
/// each octet.
fn run<T>(future: impl Future<Output = T>) -> T {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1000 {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
    }
    panic!("the future never completes");
}

type Read2<E> = (Result<SectionPrefix, DecodeSectionPrefixError<E>>, Vec<u8>);

/// The prefix at the start of the source, and the rest of the source.
#[call(sync)]
async fn prefix_and_rest<F: Read<Metadata = ()>, A: ReceiverAccess<Family = F>>(
    io: &mut A,
) -> Read2<F::Error> {
    read_prefix_and_rest(io).await
}

/// Polls a read of the prefix `polls` times, which leaves it waiting, drops
/// it, and reads a prefix again from what is left.
#[call(sync)]
async fn read_dropped<F: Read<Metadata = ()>, A: ReceiverAccess<Family = F>>(
    io: &mut A,
    polls: usize,
) -> Read2<F::Error> {
    {
        let mut read = pin!(SectionPrefix::decode_from(&mut *io));
        for _ in 0..polls {
            let polled = poll_fn(|cx| Poll::Ready(read.as_mut().poll(cx))).await;
            assert!(polled.is_pending(), "the read was meant to be waiting");
        }
    }
    read_prefix_and_rest(io).await
}

async fn read_prefix_and_rest<F: Read<Metadata = ()>, A: ReceiverAccess<Family = F>>(
    io: &mut A,
) -> Read2<F::Error> {
    let prefix = SectionPrefix::decode_from(&mut *io).await;
    let mut rest = BytesMut::new();
    let _ = io.read_to_end(&mut rest).await;
    (prefix, rest.to_vec())
}

fn field<const N: u8>(value: u64, padding: u8) -> PrefixedField {
    PrefixedField::new::<N>(PrefixedInt::from(value), padding).unwrap()
}

fn prefix(
    encoded_insert_count: PrefixedField,
    negative: bool,
    delta_base: PrefixedField,
) -> SectionPrefix {
    SectionPrefix::new(encoded_insert_count, negative, delta_base).unwrap()
}

/// The octets of `prefix`.
fn octets(prefix: &SectionPrefix) -> Vec<u8> {
    let mut wire = Vec::new();
    integer::write::<8, _>(&mut wire, 0, prefix.encoded_insert_count()).unwrap();
    let sign = if prefix.is_negative() { 0x80 } else { 0 };
    integer::write::<7, _>(&mut wire, sign, prefix.delta_base()).unwrap();
    wire
}

#[test]
fn a_prefix_read_one_octet_at_a_time_is_the_prefix_read_from_memory() {
    let cases = [
        prefix(field::<8>(0, 0), false, field::<7>(0, 0)),
        prefix(field::<8>(0, 0), false, field::<7>(126, 0)),
        prefix(field::<8>(0, 0), false, field::<7>(127, 0)),
        prefix(field::<8>(0, 0), true, field::<7>(3, 0)),
        prefix(field::<8>(254, 0), true, field::<7>(0, 0)),
        prefix(field::<8>(255, 0), true, field::<7>(127, 0)),
        // Padded integers keep their padding.
        prefix(field::<8>(0, 0), false, field::<7>(5, 0)),
        prefix(field::<8>(1, 0), false, field::<7>(127, 2)),
        prefix(field::<8>(255, 3), true, field::<7>(300, 1)),
        // The largest integers.
        prefix(field::<8>(u64::MAX, 0), true, field::<7>(u64::MAX, 0)),
        prefix(field::<8>(1 << 40, 0), false, field::<7>(1 << 62, 0)),
    ];
    for expected in cases {
        let wire = octets(&expected);
        let mut with_rest = wire.clone();
        with_rest.extend_from_slice(&[0xd1, 0x51]);

        let mut memory = &with_rest[..];
        let (read, rest) = memory.sync_prefix_and_rest_unpin();
        assert_eq!(read.unwrap(), expected, "{wire:02x?}");
        assert_eq!(rest, [0xd1, 0x51]);

        let mut waiting = Trickle {
            rest: &with_rest,
            waiting: false,
        };
        let (read, rest) = run(waiting.prefix_and_rest_unpin());
        assert_eq!(read.unwrap(), expected, "{wire:02x?}");
        assert_eq!(rest, [0xd1, 0x51]);
    }
}

#[test]
fn a_prefix_that_ends_early_or_is_not_an_integer_fails_at_its_field() {
    type Failure = DecodeSectionPrefixError<core::convert::Infallible>;
    let read = |wire: &[u8]| {
        let mut memory = wire;
        let (read, rest) = memory.sync_prefix_and_rest_unpin();
        // The source that waits fails the same way.
        let mut waiting = Trickle {
            rest: wire,
            waiting: false,
        };
        let (again, again_rest) = run(waiting.prefix_and_rest_unpin());
        assert_eq!(format!("{read:?}"), format!("{again:?}"));
        assert_eq!(rest, again_rest);
        (read.unwrap_err(), rest)
    };
    let ended = |error: &ReadArrayError<_>| matches!(error, ReadArrayError::Incomplete { .. });

    let (error, _) = read(&[]);
    assert!(
        matches!(&error, Failure::InsertCountOctet { source } if ended(source)),
        "{error:?}"
    );
    // The integer of the first octet goes on, and the source ends.
    let (error, _) = read(&[0xff]);
    assert!(
        matches!(&error, Failure::InsertCountOctet { source } if ended(source)),
        "{error:?}"
    );
    let (error, _) = read(&[0xff, 0x80]);
    assert!(
        matches!(&error, Failure::InsertCountOctet { source } if ended(source)),
        "{error:?}"
    );
    let (error, _) = read(&[0x00]);
    assert!(
        matches!(&error, Failure::DeltaBaseOctet { source } if ended(source)),
        "{error:?}"
    );
    let (error, _) = read(&[0x00, 0xff, 0x80]);
    assert!(
        matches!(&error, Failure::DeltaBaseOctet { source } if ended(source)),
        "{error:?}"
    );

    // Ten continuation octets of a number that goes on; the eleventh is not
    // read.
    let mut wire = vec![0xff];
    wire.extend([0x80; 10]);
    wire.push(0x00);
    let (error, rest) = read(&wire);
    assert!(
        matches!(
            &error,
            Failure::InsertCount {
                source: ReadError::TooLong
            }
        ),
        "{error:?}"
    );
    assert_eq!(rest, [0x00]);
    let mut wire = vec![0x00, 0x7f];
    wire.extend([0x80; 10]);
    wire.push(0x00);
    let (error, rest) = read(&wire);
    assert!(
        matches!(
            &error,
            Failure::DeltaBase {
                source: ReadError::TooLong
            }
        ),
        "{error:?}"
    );
    assert_eq!(rest, [0x00]);
    // A value past 64 bits.
    let mut wire = vec![0xff];
    wire.extend([0xff; 9]);
    wire.push(0x7f);
    let (error, _) = read(&wire);
    assert!(
        matches!(
            &error,
            Failure::InsertCount {
                source: ReadError::Overflow
            }
        ),
        "{error:?}"
    );
    let mut wire = vec![0x00, 0x7f];
    wire.extend([0xff; 9]);
    wire.push(0x7f);
    let (error, _) = read(&wire);
    assert!(
        matches!(
            &error,
            Failure::DeltaBase {
                source: ReadError::Overflow
            }
        ),
        "{error:?}"
    );
}

#[test]
fn a_failure_of_the_source_is_the_failure_of_the_read_at_the_octet() {
    // The failure is due after `fail_after` octets: the first of four, or
    // inside either integer.
    let wire = [0xff, 0x00, 0x7f, 0x00, 0xd1];
    for (fail_after, in_insert_count) in [(0, true), (1, true), (2, false), (3, false)] {
        let mut host = Flaky::new(&wire, fail_after);
        let (read, _) = run(host.prefix_and_rest_unpin());
        let error = read.unwrap_err();
        let source = match (&error, in_insert_count) {
            (DecodeSectionPrefixError::InsertCountOctet { source }, true)
            | (DecodeSectionPrefixError::DeltaBaseOctet { source }, false) => source,
            _ => panic!("{fail_after}: {error:?}"),
        };
        assert!(matches!(
            source,
            ReadArrayError::Receiver { completed: 0, .. }
        ));
        assert!(matches!(error.host_error(), Some(Hiccup)));
    }
    // Nothing of the source's own is in the other failures.
    let mut memory = &[0xffu8][..];
    let (read, _) = memory.sync_prefix_and_rest_unpin();
    assert!(read.unwrap_err().host_error().is_none());
}

#[test]
fn a_read_dropped_midway_has_taken_the_octets_it_read() {
    // The source waits once before each octet: the first poll takes nothing,
    // and each later one takes an octet.
    let wire = [0xff, 0x00, 0x7f, 0x00, 0xd1];
    for (polls, taken) in [(0, 0), (1, 0), (2, 1), (3, 2), (4, 3)] {
        let mut host = Trickle {
            rest: &wire,
            waiting: false,
        };
        let (read, rest) = run(host.read_dropped_unpin(polls));
        // The next read starts at the octet after those the dropped one took:
        // the prefix is not kept anywhere.
        let mut again = &wire[taken..];
        let (expected, expected_rest) = again.sync_prefix_and_rest_unpin();
        assert_eq!(
            format!("{read:?}"),
            format!("{expected:?}"),
            "after {polls} polls"
        );
        assert_eq!(rest, expected_rest);
    }
    // After the first octet the read starts at the zero Encoded Insert Count:
    // 00 is the Encoded Insert Count, and 7f 00 is the Delta Base 127.
    let mut host = Trickle {
        rest: &wire,
        waiting: false,
    };
    let (read, rest) = run(host.read_dropped_unpin(2));
    assert_eq!(
        read.unwrap(),
        prefix(field::<8>(0, 0), false, field::<7>(127, 0))
    );
    assert_eq!(rest, [0xd1]);
}
