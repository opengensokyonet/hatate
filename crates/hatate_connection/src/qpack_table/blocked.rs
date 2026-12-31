//! The streams whose field section waits for entries the dynamic table has
//! not received yet ([RFC 9204 §2.1.2], [RFC 9204 §2.2.1]).
//!
//! The payload of a blocked section stays with the task that reads it, which
//! waits with its waker registered here; the table wakes it once the
//! insertions its section requires have arrived. The number of streams
//! registered is limited by what SETTINGS_QPACK_BLOCKED_STREAMS told the
//! peer ([RFC 9204 §5]).
//!
//! [RFC 9204 §2.1.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2
//! [RFC 9204 §2.2.1]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.1
//! [RFC 9204 §5]: https://www.rfc-editor.org/rfc/rfc9204.html#section-5
use alloc::vec::Vec;
use core::task::Waker;

use snafu::Snafu;

use crate::{quic::StreamId, wakes::Wakes};

/// The peer left more streams blocked than SETTINGS_QPACK_BLOCKED_STREAMS
/// allows ([RFC 9204 §2.1.2]).
///
/// [RFC 9204 §2.1.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("more than {maximum} streams are blocked"))]
pub(crate) struct TooManyBlockedStreamsError {
    /// The number of streams the setting allows.
    pub(crate) maximum: usize,
}

/// A stream whose section is blocked.
#[derive(Debug)]
struct Blocked {
    stream: StreamId,
    /// The insertions its section requires, which the table must have
    /// received.
    required_insert_count: u64,
    waker: Waker,
}

/// The streams that are blocked now.
#[derive(Debug)]
pub(crate) struct BlockedStreams {
    maximum: usize,
    streams: Vec<Blocked>,
    wakes: Wakes,
}

impl BlockedStreams {
    /// No stream is blocked, and `maximum` may be.
    pub(crate) const fn new(maximum: usize, wakes: Wakes) -> Self {
        Self {
            wakes,
            maximum,
            streams: Vec::new(),
        }
    }

    /// Registers `stream` as blocked until the table has received
    /// `required_insert_count` insertions, to wake `waker` then. A stream
    /// that is registered already has its requirement and waker replaced:
    /// it is the same blocked stream, read again.
    ///
    /// # Errors
    ///
    /// [`TooManyBlockedStreamsError`] when `stream` is not registered and
    /// `maximum` streams are.
    pub(crate) fn block(
        &mut self,
        stream: StreamId,
        required_insert_count: u64,
        task: &mut Option<Waker>,
    ) -> Result<(), TooManyBlockedStreamsError> {
        if let Some(blocked) = self
            .streams
            .iter_mut()
            .find(|blocked| blocked.stream == stream)
        {
            blocked.required_insert_count = required_insert_count;
            self.wakes.discard(core::mem::replace(
                &mut blocked.waker,
                task.take().expect("one registration"),
            ));
            return Ok(());
        }
        if self.streams.len() >= self.maximum {
            return Err(TooManyBlockedStreamsError {
                maximum: self.maximum,
            });
        }
        self.streams.push(Blocked {
            stream,
            required_insert_count,
            waker: task.take().expect("one registration"),
        });
        Ok(())
    }

    /// Removes `stream` from the blocked ones, if it is one: its section was
    /// read, or the stream is given up.
    pub(crate) fn unblock(&mut self, stream: StreamId) {
        for blocked in self
            .streams
            .extract_if(.., |blocked| blocked.stream == stream)
        {
            self.wakes.discard(blocked.waker);
        }
    }

    /// Wakes, and removes, the streams whose sections the table can read now
    /// that it has received `inserted` insertions.
    pub(crate) fn wake_ready(&mut self, inserted: u64) {
        let ready = self
            .streams
            .extract_if(.., |blocked| blocked.required_insert_count <= inserted);
        self.wakes.wake_all(ready.map(|blocked| blocked.waker));
    }

    /// Wakes, and removes, all the streams, for the connection ended.
    pub(crate) fn wake_all(&mut self) {
        self.wakes
            .wake_all(self.streams.drain(..).map(|blocked| blocked.waker));
    }

    pub(super) const fn wakes_mut(&mut self) -> &mut Wakes {
        &mut self.wakes
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.streams.len()
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicUsize, Ordering};

    use sakuya_var_int::VarInt;

    use super::*;

    #[derive(Default)]
    struct Counter(AtomicUsize);

    impl Wake for Counter {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn counting() -> (Arc<Counter>, Waker) {
        let counter = Arc::new(Counter::default());
        (counter.clone(), Waker::from(counter))
    }

    fn woken(counter: &Counter) -> usize {
        counter.0.load(Ordering::SeqCst)
    }

    fn stream(number: u32) -> StreamId {
        StreamId::new(VarInt::from_u32(number * 4))
    }

    #[test]
    fn a_stream_is_woken_once_its_insertions_arrived_and_no_longer_blocked() {
        let mut blocked = BlockedStreams::new(4, Wakes::default());
        let (two, two_waker) = counting();
        let (five, five_waker) = counting();
        blocked
            .block(stream(0), 2, &mut Some(two_waker.clone()))
            .unwrap();
        blocked
            .block(stream(1), 5, &mut Some(five_waker.clone()))
            .unwrap();
        blocked.wake_ready(1);
        assert_eq!((woken(&two), woken(&five)), (0, 0));
        blocked.wake_ready(2);
        assert_eq!((woken(&two), woken(&five)), (1, 0));
        assert_eq!(blocked.len(), 1);
        blocked.wake_ready(9);
        assert_eq!((woken(&two), woken(&five)), (1, 1));
        assert_eq!(blocked.len(), 0);
    }

    #[test]
    fn a_stream_read_again_is_the_same_blocked_stream() {
        let mut blocked = BlockedStreams::new(1, Wakes::default());
        let (first, first_waker) = counting();
        let (second, second_waker) = counting();
        blocked
            .block(stream(0), 2, &mut Some(first_waker.clone()))
            .unwrap();
        blocked
            .block(stream(0), 3, &mut Some(second_waker.clone()))
            .unwrap();
        assert_eq!(blocked.len(), 1);
        blocked.wake_ready(2);
        assert_eq!((woken(&first), woken(&second)), (0, 0), "needs 3 now");
        blocked.wake_ready(3);
        assert_eq!((woken(&first), woken(&second)), (0, 1), "the new waker");
    }

    #[test]
    fn more_streams_than_the_maximum_are_refused_until_one_is_unblocked() {
        let mut blocked = BlockedStreams::new(2, Wakes::default());
        let waker = Waker::noop();
        blocked
            .block(stream(0), 1, &mut Some(waker.clone()))
            .unwrap();
        blocked
            .block(stream(1), 1, &mut Some(waker.clone()))
            .unwrap();
        assert_eq!(
            blocked.block(stream(2), 1, &mut Some(waker.clone())),
            Err(TooManyBlockedStreamsError { maximum: 2 })
        );
        blocked.unblock(stream(0));
        blocked
            .block(stream(2), 1, &mut Some(waker.clone()))
            .unwrap();
    }

    #[test]
    fn waking_all_wakes_whatever_is_required() {
        let mut blocked = BlockedStreams::new(4, Wakes::default());
        let (counter, waker) = counting();
        blocked
            .block(stream(0), u64::MAX, &mut Some(waker.clone()))
            .unwrap();
        blocked.wake_all();
        assert_eq!(woken(&counter), 1);
        assert_eq!(blocked.len(), 0);
    }
}
