use alloc::{vec, vec::Vec};
use core::{
    num::NonZeroUsize,
    task::{Poll, Waker},
};

use bytes::Bytes;
use hatate_connection::{
    driver_declarations::Wakes,
    protocol::{RequestAbortHandle, StreamSide},
    quic::StreamId,
    test_support::MemoryLayer,
};
use nitori_io::Value;
use sakuya_var_int::VarInt;

use super::{Admission, StreamDatagrams, StreamDatagramsRemains};
use crate::{DatagramDriverArgs, NoDatagramSemanticsError, QueueBounds, store::ForbidOutcome};

mod delivery;

type Datagrams = StreamDatagrams<MemoryLayer>;
type Next = Poll<Result<Option<Value<Bytes, ()>>, NoDatagramSemanticsError>>;

impl StreamDatagrams<MemoryLayer> {
    fn deliver(&mut self, stream: StreamId) {
        self.delivered(stream, RequestAbortHandle::for_test());
    }

    /// Whether the request has no datagram semantics from now on.
    fn forbid(&mut self, stream: StreamId) -> bool {
        self.with_store(|store, effects| store.forbid(stream, effects)) == ForbidOutcome::Forbidden
    }

    fn take_abort(&self, stream: StreamId, side: StreamSide) -> bool {
        self.store().take_abort(stream, side)
    }

    fn payloads(&self, stream: StreamId) -> Vec<Vec<u8>> {
        self.store().payloads(stream)
    }
}

/// What the application does, on a connection that lives and on one that ended.
macro_rules! uses {
    ($of:ident) => {
        impl $of<MemoryLayer> {
            /// The first use of the datagrams.
            fn open(&mut self, stream: StreamId) -> Result<(), NoDatagramSemanticsError> {
                self.with_store(|store, _| store.open(stream))
            }

            /// The last that could use `side` of the datagrams is gone.
            fn let_go(&mut self, stream: StreamId, side: StreamSide) {
                self.with_store(|store, effects| store.let_go(stream, side, effects));
            }

            fn poll_receive(&mut self, stream: StreamId, waker: &Waker) -> Next {
                self.with_store(|store, effects| {
                    store.poll_receive(stream, &mut None, waker, true, effects)
                })
            }
        }
    };
}
uses!(StreamDatagrams);
uses!(StreamDatagramsRemains);

impl StreamDatagramsRemains<MemoryLayer> {
    fn queued(&mut self, stream: StreamId) -> Option<(usize, usize)> {
        self.with_store(|store, _| store.queued(stream))
    }

    fn unclaimed(&mut self) -> (Vec<StreamId>, usize) {
        self.with_store(|store, _| store.unclaimed())
    }
}

impl StreamDatagrams<MemoryLayer> {
    /// The end of the stream is dropped with its component.
    fn released(&mut self, stream: StreamId, side: StreamSide) {
        self.side_closed(stream, side);
        self.let_go(stream, side);
    }
}

fn bounds(datagrams: usize, bytes: usize) -> QueueBounds {
    QueueBounds {
        datagrams: NonZeroUsize::new(datagrams).unwrap(),
        bytes,
    }
}

fn kept(stream_queue: QueueBounds, unclaimed: QueueBounds) -> Datagrams {
    let (layer, _) = hatate_connection::test_support::memory_layers();
    StreamDatagrams::new(
        DatagramDriverArgs {
            stream_queue,
            unclaimed,
            sent_h3_datagram: true,
            datagram_protocols: Vec::new(),
        },
        layer,
        Wakes::default(),
    )
}

fn default_kept() -> Datagrams {
    kept(QueueBounds::default(), QueueBounds::default())
}

/// The request stream with the Quarter Stream ID `quarter`.
fn stream(quarter: u32) -> StreamId {
    StreamId::new(VarInt::from_u32(4 * quarter))
}

/// A datagram for the stream with the Quarter Stream ID `quarter`, below 64,
/// carrying `payload`.
fn datagram(quarter: u8, payload: &[u8]) -> Value<Bytes, ()> {
    assert!(quarter < 64, "one byte holds the Quarter Stream ID");
    let mut bytes = vec![quarter];
    bytes.extend_from_slice(payload);
    received(bytes)
}

/// A datagram as the layer gives it.
fn received(value: impl Into<Bytes>) -> Value<Bytes, ()> {
    Value {
        value: value.into(),
        metadata: (),
    }
}

fn receive(datagrams: &mut Datagrams, quarter: u8, payload: &[u8]) {
    datagrams
        .received(datagram(quarter, payload), |_| Admission::Unseen, |_| false)
        .unwrap();
}

fn payloads(datagrams: &Datagrams, quarter: u32) -> Vec<Vec<u8>> {
    datagrams.payloads(stream(quarter))
}

#[test]
fn a_datagram_of_a_used_stream_is_queued_after_its_quarter_stream_id() {
    let mut datagrams = default_kept();
    datagrams.deliver(stream(1));
    datagrams.open(stream(1)).unwrap();
    receive(&mut datagrams, 1, b"one");
    receive(&mut datagrams, 1, b"");
    assert_eq!(payloads(&datagrams, 1), [b"one".to_vec(), Vec::new()]);
    assert_eq!(datagrams.queued(stream(1)), Some((2, 3)));
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
}

#[test]
fn a_datagram_up_to_the_last_delivered_stream_that_is_not_kept_is_dropped() {
    let mut datagrams = default_kept();
    datagrams.deliver(stream(2));
    // Stream 1 never reached the application, or is done with.
    receive(&mut datagrams, 1, b"late");
    assert_eq!(datagrams.queued(stream(1)), None);
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
}

#[test]
fn a_datagram_of_a_later_stream_waits_unclaimed_and_moves_when_datagrams_are_used() {
    let mut datagrams = default_kept();
    receive(&mut datagrams, 0, b"a");
    receive(&mut datagrams, 3, b"bc");
    receive(&mut datagrams, 0, b"d");
    assert_eq!(
        datagrams.unclaimed(),
        (vec![stream(0), stream(3), stream(0)], 4)
    );

    datagrams.deliver(stream(0));
    datagrams.open(stream(0)).unwrap();
    assert_eq!(payloads(&datagrams, 0), [b"a".to_vec(), b"d".to_vec()]);
    assert_eq!(datagrams.unclaimed(), (vec![stream(3)], 2));

    datagrams.deliver(stream(3));
    datagrams.open(stream(3)).unwrap();
    assert_eq!(payloads(&datagrams, 3), [b"bc".to_vec()]);
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
}

#[test]
fn a_closed_receiving_side_takes_no_more_and_keeps_its_queue() {
    let mut datagrams = default_kept();
    datagrams.deliver(stream(0));
    datagrams.open(stream(0)).unwrap();
    receive(&mut datagrams, 0, b"kept");
    datagrams.side_closed(stream(0), StreamSide::Receive);
    receive(&mut datagrams, 0, b"dropped");
    assert_eq!(payloads(&datagrams, 0), [b"kept".to_vec()]);
}

#[test]
fn a_full_stream_queue_drops_the_datagram_that_comes() {
    // By the count.
    let mut datagrams = kept(bounds(2, 100), QueueBounds::default());
    datagrams.deliver(stream(0));
    datagrams.open(stream(0)).unwrap();
    for payload in [b"1", b"2", b"3"] {
        receive(&mut datagrams, 0, payload);
    }
    assert_eq!(payloads(&datagrams, 0), [b"1".to_vec(), b"2".to_vec()]);

    // By the bytes.
    let mut datagrams = kept(bounds(10, 5), QueueBounds::default());
    datagrams.deliver(stream(0));
    datagrams.open(stream(0)).unwrap();
    for payload in [&b"abc"[..], b"def", b"gh"] {
        receive(&mut datagrams, 0, payload);
    }
    assert_eq!(payloads(&datagrams, 0), [b"abc".to_vec(), b"gh".to_vec()]);
}

#[test]
fn a_full_unclaimed_buffer_drops_the_oldest() {
    // By the count.
    let mut datagrams = kept(QueueBounds::default(), bounds(2, 100));
    for quarter in 1..=3 {
        receive(&mut datagrams, quarter, b"x");
    }
    assert_eq!(datagrams.unclaimed(), (vec![stream(2), stream(3)], 2));

    // By the bytes, and one larger than the bound is dropped itself.
    let mut datagrams = kept(QueueBounds::default(), bounds(10, 5));
    receive(&mut datagrams, 1, b"ab");
    receive(&mut datagrams, 2, b"cd");
    receive(&mut datagrams, 3, b"efg");
    assert_eq!(datagrams.unclaimed(), (vec![stream(2), stream(3)], 5));
    receive(&mut datagrams, 4, b"too long");
    assert_eq!(datagrams.unclaimed(), (vec![stream(2), stream(3)], 5));
}

#[test]
fn moving_unclaimed_datagrams_drops_those_over_the_stream_queue() {
    let mut datagrams = kept(bounds(2, 100), QueueBounds::default());
    for payload in [b"1", b"2", b"3"] {
        receive(&mut datagrams, 0, payload);
    }
    datagrams.deliver(stream(0));
    datagrams.open(stream(0)).unwrap();
    assert_eq!(payloads(&datagrams, 0), [b"1".to_vec(), b"2".to_vec()]);
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
}

#[test]
fn without_the_setting_sent_every_datagram_is_dropped() {
    let (layer, _) = hatate_connection::test_support::memory_layers();
    let mut datagrams = StreamDatagrams::<MemoryLayer>::new(
        DatagramDriverArgs {
            stream_queue: QueueBounds::default(),
            unclaimed: QueueBounds::default(),
            sent_h3_datagram: false,
            datagram_protocols: Vec::new(),
        },
        layer,
        Wakes::default(),
    );
    datagrams.deliver(stream(0));
    receive(&mut datagrams, 0, b"a");
    receive(&mut datagrams, 1, b"b");
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
    // A datagram that cannot be read is still an error.
    assert!(
        datagrams
            .received(received(&[0x40][..]), |_| Admission::Unseen, |_| false)
            .is_err()
    );
}

#[test]
fn a_datagram_that_cannot_be_read_is_an_error() {
    let mut datagrams = default_kept();
    // Too short for its Quarter Stream ID.
    assert!(
        datagrams
            .received(received(Bytes::new()), |_| Admission::Unseen, |_| false)
            .is_err()
    );
    assert!(
        datagrams
            .received(received(&[0x40][..]), |_| Admission::Unseen, |_| false)
            .is_err()
    );
    // 2^60, one over the largest Quarter Stream ID.
    assert!(
        datagrams
            .received(
                received(&[0xd0, 0, 0, 0, 0, 0, 0, 0][..]),
                |_| Admission::Unseen,
                |_| false
            )
            .is_err()
    );
    // 2^60 − 1 is read.
    assert!(
        datagrams
            .received(
                received(&[0xcf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..]),
                |_| Admission::Unseen,
                |_| false
            )
            .is_ok()
    );
}

#[test]
fn forbidding_datagrams_after_one_came_aborts_both_ends() {
    let mut datagrams = default_kept();
    datagrams.deliver(stream(0));
    receive(&mut datagrams, 0, b"a");
    assert!(datagrams.forbid(stream(0)));
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
    assert!(datagrams.take_abort(stream(0), StreamSide::Send));
    assert!(datagrams.take_abort(stream(0), StreamSide::Receive));
    assert!(!datagrams.take_abort(stream(0), StreamSide::Receive));
    // Both sides are closed, but the reader and the writer are held: the
    // judgement is kept for them.
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
    assert_eq!(datagrams.open(stream(0)), Err(NoDatagramSemanticsError));
    datagrams.released(stream(0), StreamSide::Send);
    assert_eq!(datagrams.open(stream(0)), Err(NoDatagramSemanticsError));
    datagrams.released(stream(0), StreamSide::Receive);
    assert_eq!(datagrams.queued(stream(0)), None);
}

#[test]
fn a_datagram_after_denial_of_semantics_aborts_both_ends() {
    let mut datagrams = default_kept();
    datagrams.deliver(stream(0));
    assert!(datagrams.forbid(stream(0)));
    assert!(!datagrams.take_abort(stream(0), StreamSide::Send));
    receive(&mut datagrams, 0, b"a");
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
    assert!(datagrams.take_abort(stream(0), StreamSide::Send));
    assert!(datagrams.take_abort(stream(0), StreamSide::Receive));
}

#[test]
fn a_request_that_uses_datagrams_is_not_aborted() {
    let mut datagrams = default_kept();
    datagrams.deliver(stream(0));
    receive(&mut datagrams, 0, b"a");
    assert_eq!(datagrams.open(stream(0)), Ok(()));
    assert!(!datagrams.forbid(stream(0)));
    receive(&mut datagrams, 0, b"b");
    assert_eq!(payloads(&datagrams, 0), [b"a".to_vec(), b"b".to_vec()]);
    assert!(!datagrams.take_abort(stream(0), StreamSide::Receive));

    // Once datagrams are forbidden, a request cannot use them.
    datagrams.deliver(stream(1));
    assert!(datagrams.forbid(stream(1)));
    assert_eq!(datagrams.open(stream(1)), Err(NoDatagramSemanticsError));
}

#[test]
fn a_stream_is_kept_while_its_reader_or_writer_is_held() {
    let mut datagrams = default_kept();
    datagrams.deliver(stream(0));
    datagrams.side_closed(stream(0), StreamSide::Send);
    datagrams.side_closed(stream(0), StreamSide::Receive);
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
    datagrams.released(stream(0), StreamSide::Send);
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
    datagrams.released(stream(0), StreamSide::Receive);
    assert_eq!(datagrams.queued(stream(0)), None);
    // A datagram for it is dropped, not kept unclaimed.
    receive(&mut datagrams, 0, b"a");
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
}

#[test]
fn a_released_stream_is_forgotten_once_no_receiver_has_its_queue_to_take() {
    let mut datagrams = default_kept();
    // A copy takes what is queued after the ends were dropped.
    datagrams.deliver(stream(1));
    datagrams.open(stream(1)).unwrap();
    receive(&mut datagrams, 1, b"b");
    datagrams.released(stream(1), StreamSide::Send);
    datagrams.side_closed(stream(1), StreamSide::Receive);
    assert_eq!(datagrams.queued(stream(1)), Some((1, 1)));
    datagrams.let_go(stream(1), StreamSide::Receive);
    assert_eq!(datagrams.queued(stream(1)), None);

    // Without one, the queue goes with them.
    datagrams.deliver(stream(2));
    datagrams.open(stream(2)).unwrap();
    receive(&mut datagrams, 2, b"c");
    datagrams.released(stream(2), StreamSide::Send);
    assert_eq!(datagrams.queued(stream(2)), Some((1, 1)));
    datagrams.released(stream(2), StreamSide::Receive);
    assert_eq!(datagrams.queued(stream(2)), None);
}

#[test]
fn a_datagram_after_the_receiving_side_closed_is_dropped_even_without_semantics() {
    let mut datagrams = default_kept();
    datagrams.deliver(stream(0));
    datagrams.side_closed(stream(0), StreamSide::Receive);
    assert!(datagrams.forbid(stream(0)));
    receive(&mut datagrams, 0, b"a");
    assert!(!datagrams.take_abort(stream(0), StreamSide::Send));
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
}

#[test]
fn a_datagram_of_a_stream_waiting_to_be_accepted_waits_unclaimed() {
    let mut datagrams = default_kept();
    datagrams.deliver(stream(2));
    datagrams.open(stream(2)).unwrap();
    // The stream 1 waits in the queue of requests, behind the stream 2.
    datagrams
        .received(
            datagram(1, b"a"),
            |waiting| {
                if waiting == stream(1) {
                    Admission::Pending
                } else {
                    Admission::Unseen
                }
            },
            |_| false,
        )
        .unwrap();
    assert_eq!(datagrams.unclaimed(), (vec![stream(1)], 1));
    datagrams.deliver(stream(1));
    datagrams.open(stream(1)).unwrap();
    assert_eq!(payloads(&datagrams, 1), [b"a".to_vec()]);
    // One that does not wait is dropped.
    datagrams
        .received(
            datagram(0, b"b"),
            |waiting| {
                if waiting == stream(1) {
                    Admission::Pending
                } else {
                    Admission::Unseen
                }
            },
            |_| false,
        )
        .unwrap();
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
}

#[test]
fn undecided_delivery_preserves_the_shared_buffer_and_its_limits() {
    let mut datagrams = kept(QueueBounds::default(), bounds(3, 4));
    receive(&mut datagrams, 0, b"a");
    receive(&mut datagrams, 1, b"bc");
    datagrams.deliver(stream(0));
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
    assert_eq!(datagrams.unclaimed(), (vec![stream(0), stream(1)], 3));

    // An empty payload counts towards the shared datagram limit.
    receive(&mut datagrams, 0, b"");
    receive(&mut datagrams, 1, b"d");
    assert_eq!(
        datagrams.unclaimed(),
        (vec![stream(1), stream(0), stream(1)], 3)
    );
    // A single oversized payload cannot evict any of the existing entries.
    receive(&mut datagrams, 0, b"large");
    assert_eq!(
        datagrams.unclaimed(),
        (vec![stream(1), stream(0), stream(1)], 3)
    );
    // The byte limit now forces eviction through the last pending entry.
    receive(&mut datagrams, 0, b"full");
    assert_eq!(datagrams.unclaimed(), (vec![stream(0)], 4));
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
    datagrams.open(stream(0)).unwrap();
    assert_eq!(payloads(&datagrams, 0), [b"full".to_vec()]);
}

#[test]
fn the_first_use_moves_only_the_selected_stream_once() {
    let mut datagrams = default_kept();
    receive(&mut datagrams, 1, b"first");
    receive(&mut datagrams, 0, b"a");
    datagrams.deliver(stream(0));
    datagrams.deliver(stream(1));
    receive(&mut datagrams, 1, b"");
    receive(&mut datagrams, 0, b"bc");
    receive(&mut datagrams, 1, b"last");
    assert_eq!(datagrams.queued(stream(0)), Some((0, 0)));
    assert_eq!(datagrams.queued(stream(1)), Some((0, 0)));

    datagrams.open(stream(0)).unwrap();
    assert_eq!(datagrams.queued(stream(0)), Some((2, 3)));
    assert_eq!(payloads(&datagrams, 0), [b"a".to_vec(), b"bc".to_vec()]);
    receive(&mut datagrams, 0, b"d");
    datagrams.open(stream(0)).unwrap();
    assert_eq!(datagrams.queued(stream(0)), Some((3, 4)));
    assert_eq!(
        payloads(&datagrams, 0),
        [b"a".to_vec(), b"bc".to_vec(), b"d".to_vec()]
    );
    assert_eq!(
        datagrams.unclaimed(),
        (vec![stream(1), stream(1), stream(1)], 9)
    );
    assert_eq!(datagrams.queued(stream(1)), Some((0, 0)));
    datagrams.open(stream(1)).unwrap();
    assert_eq!(
        payloads(&datagrams, 1),
        [b"first".to_vec(), Vec::new(), b"last".to_vec()]
    );
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
}

#[test]
fn undecided_transfer_drops_new_entries_that_exceed_either_stream_limit() {
    let mut datagrams = kept(bounds(2, 3), QueueBounds::default());
    datagrams.deliver(stream(0));
    for payload in [&b"ab"[..], b"cd", b"", b"x"] {
        receive(&mut datagrams, 0, payload);
    }
    // "cd" exceeds the byte limit. The empty entry fits and fills the
    // final slot, so "x" exceeds the count even though one byte remains.
    datagrams.open(stream(0)).unwrap();
    assert_eq!(payloads(&datagrams, 0), [b"ab".to_vec(), Vec::new()]);
    assert_eq!(datagrams.queued(stream(0)), Some((2, 2)));
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
}

#[test]
fn undecided_release_removes_only_that_stream_from_the_shared_buffer() {
    let mut datagrams = default_kept();
    datagrams.deliver(stream(0));
    datagrams.deliver(stream(1));
    receive(&mut datagrams, 0, b"old");
    receive(&mut datagrams, 1, b"a");
    receive(&mut datagrams, 0, b"");
    receive(&mut datagrams, 1, b"bc");
    datagrams.released(stream(0), StreamSide::Send);
    datagrams.released(stream(0), StreamSide::Receive);
    assert_eq!(datagrams.queued(stream(0)), None);
    assert_eq!(datagrams.unclaimed(), (vec![stream(1), stream(1)], 3));
    datagrams.open(stream(1)).unwrap();
    assert_eq!(payloads(&datagrams, 1), [b"a".to_vec(), b"bc".to_vec()]);
}

#[test]
fn undecided_an_early_datagram_is_handled_when_the_request_denies_semantics() {
    let mut datagrams = kept(bounds(1, 0), bounds(3, 8));
    let id = stream(0);
    receive(&mut datagrams, 1, b"keep");
    receive(&mut datagrams, 0, b"a");
    datagrams.deliver(id);
    assert_eq!(datagrams.unclaimed(), (vec![stream(1), id], 5));
    assert!(datagrams.forbid(id));
    assert!(datagrams.take_abort(id, StreamSide::Receive));
    assert_eq!(datagrams.unclaimed(), (vec![stream(1)], 4));
    assert_eq!(datagrams.queued(id), Some((0, 0)));
}

#[test]
fn undecided_a_notice_survives_eviction_after_a_request_is_taken() {
    for before in [true, false] {
        let mut datagrams = kept(bounds(1, 1), bounds(1, 1));
        let id = stream(0);
        if before {
            receive(&mut datagrams, 0, b"");
        }
        datagrams.deliver(id);
        if !before {
            receive(&mut datagrams, 0, b"ab");
        }
        receive(&mut datagrams, 1, b"b");
        assert_eq!(datagrams.unclaimed(), (vec![stream(1)], 1));
        assert!(datagrams.forbid(id));
        assert!(datagrams.take_abort(id, StreamSide::Send));
        assert_eq!(datagrams.unclaimed(), (vec![stream(1)], 1));
    }
}

#[test]
fn undecided_an_eviction_remembers_only_dispatched_requests_until_acceptance() {
    let mut datagrams = kept(bounds(1, 1), bounds(1, 1));
    for quarter in 0..32 {
        datagrams
            .received(
                datagram(quarter, b"aa"),
                |id| {
                    if id == stream(7) {
                        Admission::Pending
                    } else {
                        Admission::Unseen
                    }
                },
                |_| false,
            )
            .unwrap();
    }
    assert_eq!(datagrams.lost_before_accept.len(), 1);
    datagrams.deliver(stream(7));
    assert!(datagrams.lost_before_accept.is_empty());
    assert_eq!(datagrams.store().lost_before_accept(stream(7)), 1);
    datagrams.open(stream(7)).unwrap();
    assert_eq!(datagrams.queued(stream(7)), Some((0, 0)));
    receive(&mut datagrams, 7, b"y");
    assert_eq!(payloads(&datagrams, 7), [b"y".to_vec()]);
}

#[test]
fn a_late_first_use_has_the_same_per_request_allowance_and_leaves_other_ids_in_order() {
    for release_first in [true, false] {
        let mut datagrams = kept(bounds(2, 3), bounds(10, 80));
        // The application keeps a copy of each receiver.
        for i in 0..3 {
            datagrams.deliver(stream(i));
        }
        // The final two stream-zero entries compete for one slot and one
        // byte. An unrelated stream without a reader cannot be retained.
        for (i, payload) in [
            (0, &b"ab"[..]),
            (1, b"one"),
            (0, b"xx"),
            (2, b"two"),
            (0, b"c"),
            (0, b""),
            (7, b"orphan"),
        ] {
            receive(&mut datagrams, i, payload);
        }
        if release_first {
            for i in 0..3 {
                datagrams.released(stream(i), StreamSide::Send);
                datagrams.side_closed(stream(i), StreamSide::Receive);
            }
        }
        let mut remains = datagrams.take_remains();
        if !release_first {
            for i in 0..3 {
                remains.let_go(stream(i), StreamSide::Send);
            }
        }
        let (streams, bytes) = remains.unclaimed();
        assert_eq!((streams.len(), bytes), (6, 11));
        remains.open(stream(0)).unwrap();
        assert_eq!(remains.unclaimed(), (vec![stream(1), stream(2)], 6));
        assert_eq!(
            remains.poll_receive(stream(0), Waker::noop()),
            Poll::Ready(Ok(Some(received(&b"ab"[..]))))
        );
        assert_eq!(
            remains.poll_receive(stream(0), Waker::noop()),
            Poll::Ready(Ok(Some(received(&b"c"[..]))))
        );
        assert_eq!(
            remains.poll_receive(stream(0), Waker::noop()),
            Poll::Ready(Ok(None))
        );
        remains.let_go(stream(1), StreamSide::Receive);
        assert_eq!(remains.unclaimed().1, 3);
        remains.open(stream(2)).unwrap();
        assert_eq!(
            remains.poll_receive(stream(2), Waker::noop()),
            Poll::Ready(Ok(Some(received(&b"two"[..]))))
        );
        // The remaining copies keep the records, but no bytes.
        assert_eq!(remains.unclaimed().1, 0);
        for id in [stream(0), stream(2)] {
            assert_eq!(remains.queued(id), Some((0, 0)));
            remains.let_go(id, StreamSide::Receive);
        }
        assert!(remains.is_empty());
    }
}

#[test]
fn no_last_reader_no_retained_unclaimed_payload() {
    let mut datagrams = default_kept();
    for i in 0..3 {
        datagrams.deliver(stream(i));
    }
    receive(&mut datagrams, 0, b"a");
    receive(&mut datagrams, 1, b"b");
    receive(&mut datagrams, 2, b"c");
    // The application has a copy of the first two receivers.
    for i in 0..3 {
        datagrams.side_closed(stream(i), StreamSide::Receive);
        datagrams.released(stream(i), StreamSide::Send);
    }
    datagrams.let_go(stream(2), StreamSide::Receive);
    assert_eq!(datagrams.unclaimed(), (vec![stream(0), stream(1)], 2));
    datagrams.let_go(stream(1), StreamSide::Receive);
    assert_eq!(datagrams.unclaimed(), (vec![stream(0)], 1));
    let mut remains = datagrams.take_remains();
    remains.let_go(stream(0), StreamSide::Receive);
    assert!(remains.is_empty());
    assert_eq!(remains.unclaimed().1, 0);
}

#[test]
fn releasing_the_last_receiver_reclaims_the_buffer_with_the_writer_still_held() {
    for used in [false, true] {
        let mut datagrams = default_kept();
        let id = stream(0);
        datagrams.deliver(id);
        datagrams.deliver(stream(1));
        if used {
            datagrams.open(id).unwrap();
        }
        receive(&mut datagrams, 0, b"a");
        receive(&mut datagrams, 1, b"other");
        datagrams.released(id, StreamSide::Receive);
        assert_eq!(datagrams.unclaimed(), (vec![stream(1)], 5));
        assert_eq!(datagrams.queued(id), Some((0, 0)));
        if used {
            assert!(datagrams.store().send_side_open(id));
        } else {
            assert!(datagrams.forbid(id));
            assert!(datagrams.take_abort(id, StreamSide::Send));
        }
    }
}

#[test]
fn releasing_the_last_receiver_after_teardown_drops_bytes_even_if_the_writer_remains() {
    for used in [false, true] {
        let mut datagrams = default_kept();
        let id = stream(0);
        datagrams.deliver(id);
        if used {
            datagrams.open(id).unwrap();
        }
        receive(&mut datagrams, 0, b"a");
        let mut remains = datagrams.take_remains();
        remains.let_go(id, StreamSide::Receive);
        assert_eq!(remains.unclaimed(), (Vec::new(), 0));
        assert_eq!(remains.queued(id), Some((0, 0)));
        remains.let_go(id, StreamSide::Send);
        assert!(remains.is_empty());
    }
}

#[test]
fn a_reader_without_its_component_takes_no_queue_once_the_last_receiver_has_gone() {
    let mut datagrams = kept(bounds(1, 5), bounds(1, 5));
    let id = stream(0);
    datagrams.deliver(id);
    datagrams.deliver(stream(1));
    receive(&mut datagrams, 0, b"old");
    datagrams.let_go(id, StreamSide::Receive);
    assert_eq!(datagrams.unclaimed(), (Vec::new(), 0));
    receive(&mut datagrams, 1, b"other");
    receive(&mut datagrams, 0, b"late");
    assert_eq!(datagrams.unclaimed(), (vec![stream(1)], 5));
    assert!(datagrams.forbid(id));
    assert!(datagrams.take_abort(id, StreamSide::Receive));
    assert!(datagrams.take_abort(id, StreamSide::Send));
}
