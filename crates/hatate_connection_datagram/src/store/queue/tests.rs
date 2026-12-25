use alloc::{vec, vec::Vec};
use core::num::NonZeroUsize;

use sakuya_var_int::VarInt;

use super::*;

fn bounds(datagrams: usize, bytes: usize) -> QueueBounds {
    QueueBounds {
        datagrams: NonZeroUsize::new(datagrams).unwrap(),
        bytes,
    }
}

fn stream(quarter: u32) -> StreamId {
    StreamId::new(VarInt::from_u32(4 * quarter))
}

fn item(payload: &'static [u8], metadata: u8) -> Value<Bytes, u8> {
    Value {
        value: Bytes::from_static(payload),
        metadata,
    }
}

fn unclaimed(entries: &[(u32, &'static [u8], u8)]) -> Queue<Unclaimed<u8>> {
    let mut queue = Queue::new();
    for &(quarter, payload, metadata) in entries {
        let entry = Unclaimed {
            stream: stream(quarter),
            item: item(payload, metadata),
        };
        assert!(queue.push_if_fits(QueueBounds::default(), entry, payload.len()));
    }
    queue
}

fn left(queue: &Queue<Unclaimed<u8>>) -> Vec<u8> {
    queue.iter().map(|entry| entry.item.metadata).collect()
}

#[test]
fn what_does_not_fit_by_the_count_or_the_bytes_is_not_added() {
    let mut queue = Queue::new();
    assert!(queue.push_if_fits(bounds(2, 4), 'a', 3));
    assert!(!queue.push_if_fits(bounds(2, 4), 'b', 2));
    assert!(queue.push_if_fits(bounds(2, 4), 'c', 1));
    // Without a payload it still takes one of the places.
    assert!(!queue.push_if_fits(bounds(2, 4), 'd', 0));
    assert_eq!(queue.bytes(), 4);
    assert_eq!(queue.pop_front(), Some('a'));
    assert_eq!(queue.bytes(), 1);
    assert_eq!(queue.pop_front(), Some('c'));
    assert_eq!(queue.pop_front(), None);
    assert_eq!(queue.bytes(), 0);
}

#[test]
fn the_oldest_make_room_for_the_newest() {
    let mut queue = Queue::new();
    let mut lost = Vec::new();
    for (entry, len) in [('a', 1), ('b', 1), ('c', 1), ('d', 4), ('e', 5), ('f', 0)] {
        queue.push_dropping_oldest(bounds(2, 4), entry, len, |entry| lost.push(entry));
    }
    // 'e' fits not even alone, and pushes nothing out.
    assert_eq!(lost, ['a', 'b', 'c', 'e']);
    assert_eq!(queue.iter().copied().collect::<Vec<_>>(), ['d', 'f']);
    assert_eq!(queue.bytes(), 4);
}

#[test]
fn a_claim_takes_one_stream_in_order_and_drops_what_is_over_the_bounds() {
    let mut queue = unclaimed(&[
        (1, b"a", 1),
        (2, b"bb", 2),
        (1, b"cccc", 3),
        (1, b"d", 4),
        (2, b"e", 5),
    ]);
    let mut claimed = queue.claim(stream(1), bounds(9, 3));
    assert_eq!(claimed.bytes(), 2);
    assert_eq!(claimed.pop_front(), Some(item(b"a", 1)));
    assert_eq!(claimed.pop_front(), Some(item(b"d", 4)));
    assert!(claimed.is_empty());
    assert_eq!(left(&queue), [2, 5]);
    assert_eq!(queue.bytes(), 3);
    assert!(!queue.has(stream(1)));
    assert!(queue.claim(stream(1), bounds(9, 3)).is_empty());
    assert_eq!(left(&queue), [2, 5]);
}

#[test]
fn emptied_queues_keep_no_room() {
    let mut queue = unclaimed(&[(1, b"a", 1), (2, b"b", 2), (1, b"c", 3)]);
    queue.retain_streams(|id| id == stream(1));
    assert_eq!(left(&queue), [1, 3]);
    assert_eq!(queue.bytes(), 2);
    queue.discard(stream(1));
    assert_eq!((queue.bytes(), queue.entries.capacity()), (0, 0));

    let mut queue = unclaimed(&[(1, b"a", 1)]);
    queue.retain_streams(|_| false);
    assert_eq!((queue.bytes(), queue.entries.capacity()), (0, 0));

    let mut queue = unclaimed(&[(1, b"a", 1)]);
    queue.clear();
    assert_eq!((queue.bytes(), queue.entries.capacity()), (0, 0));
    assert_eq!(left(&queue), vec![0_u8; 0]);
}
