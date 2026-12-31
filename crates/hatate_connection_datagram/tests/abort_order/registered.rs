//! When the connection has the waker of a write that waits: from before the write
//! looks for an abort a last time, until it does not wait any more. Reads wait on
//! the stream alone.
use std::cell::Cell;

use super::*;

type Peer = MemoryBidirectionalStream;

/// A connection on which a datagram for the first request comes right before
/// one borrow of it, as another thread could bring it.
#[derive(Clone)]
struct Interrupted {
    shared: Shared,
    peer: Rc<MemoryLayer>,
    /// The borrows left before the datagram comes, if it is to come.
    left: Rc<Cell<Option<usize>>>,
}

impl nitori_sync::MutState for Interrupted {
    type State = ConnectionCore<Datagrams>;
    fn with_mut<U>(&mut self, f: impl FnOnce(&mut Self::State) -> U) -> U {
        nitori_sync::SharedState::with(self, f)
    }
}
impl nitori_sync::SharedState for Interrupted {
    fn with<R>(&self, op: impl FnOnce(&mut ConnectionCore<Datagrams>) -> R) -> R {
        match self.left.get() {
            Some(0) => {
                self.left.set(None);
                self.peer
                    .send_datagram(Bytes::from_static(&[0, b'x']))
                    .unwrap();
                assert!(poll(Pin::new(&mut *self.shared.driver())).is_pending());
            }
            Some(left) => self.left.set(Some(left - 1)),
            None => {}
        }
        nitori_sync::SharedState::with(&self.shared, op)
    }
}

impl Interrupted {
    fn on(case: &Case) -> Self {
        Self {
            shared: case.shared.clone(),
            peer: Rc::new(case.peer.clone()),
            left: Rc::default(),
        }
    }

    /// What one poll of `operation` gives when the datagram comes before its
    /// borrow number `borrow`; `None` when it waits after fewer borrows.
    fn poll<F: Future>(&self, borrow: usize, operation: F) -> Option<F::Output> {
        let mut operation = pin!(operation);
        self.left.set(Some(borrow));
        let polled = poll(operation.as_mut());
        if self.left.take().is_some() {
            assert!(polled.is_pending(), "the operation waits");
            return None;
        }
        match polled {
            Poll::Ready(output) => Some(output),
            Poll::Pending => panic!("the operation waits after the abort, which wakes nothing"),
        }
    }
}

/// Runs `run` on a new connection for each borrow of it that the operation
/// `run` polls makes. `run` returns whether there was one of that number.
fn at_each_borrow(role: Role, run: impl Fn(&mut Case, Interrupted, usize) -> bool) {
    let mut borrow = 0;
    loop {
        let mut case = Case::new(role);
        let shared = Interrupted::on(&case);
        if !run(&mut case, shared, borrow) {
            break;
        }
        borrow += 1;
    }
    assert_ne!(borrow, 0, "the operation borrows the connection");
}

/// What a read waits for is the stream, which an abort fails: the connection
/// is not told of it.
#[test]
fn a_read_that_waits_does_not_borrow_the_connection() {
    for (bytes, heads) in [(&[][..], 0), (&OK[..1], 0), (OK, 1)] {
        let mut case = Case::new(Role::Client);
        let shared = Interrupted::on(&case);
        let (mut stream, _peer) = requesting_on(&mut case, shared.clone(), bytes);
        for _ in 0..heads {
            read_head(&mut case, &mut stream);
        }
        let read = shared.poll(
            0,
            stream
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        );
        assert!(read.is_none());
    }

    // In the payload of a frame, and at the head of the next one.
    for bytes in [
        &[1, 3, 0, 0, 0xd9, 0, 1, b'a'][..],
        &[1, 3, 0, 0, 0xd9, 0, 2, b'a'],
    ] {
        let mut case = Case::new(Role::Client);
        let shared = Interrupted::on(&case);
        let (mut stream, _peer) = requesting_on(&mut case, shared.clone(), bytes);
        read_head(&mut case, &mut stream);
        let mut reader = pin!(
            stream
                .receive
                .take::<hatate_connection::Http>()
                .value
                .into_data_stream()
                .unwrap()
        );
        let mut data = reader.as_mut();
        let Poll::Ready(Ok(Some(_))) = poll(data.as_mut().read_chunk(MOST)) else {
            panic!("expected an octet");
        };
        assert!(shared.poll(0, data.as_mut().read_chunk(MOST)).is_none());
    }
}

#[test]
fn an_abort_amid_a_read_of_a_field_section_is_found() {
    at_each_borrow(Role::Client, |case, shared, borrow| {
        let (mut stream, peer) = requesting_on(case, shared.clone(), &OK[..4]);
        let read = shared.poll(
            borrow,
            stream
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        );
        read.is_some_and(|read| {
            assert!(matches!(
                read,
                Err(ReadRequestStreamError::RequestAborted {
                    source: hatate_connection::RequestAbortedError {
                        reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                    }
                })
            ));
            assert_both_aborted(&peer);
            true
        })
    });
}

/// Which write of a response waits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Written {
    Headers,
    Data,
    Buffered,
    /// A payload that does not tell its length.
    Unmeasured,
}

const WRITES: [Written; 4] = [
    Written::Headers,
    Written::Data,
    Written::Buffered,
    Written::Unmeasured,
];

#[test]
fn an_abort_just_before_a_write_leaves_its_waker_is_found() {
    for written in WRITES {
        at_each_borrow(Role::Server, |case, shared, borrow| {
            let room = if written == Written::Headers {
                2
            } else {
                OK.len() + 1
            };
            let (mut stream, peer) = responding_on(case, shared.clone(), room);
            if written != Written::Headers {
                complete(
                    &mut case.driver,
                    HeadersFrame(ok())
                        .encode_into(stream.send.part_mut::<hatate_connection::Http>()),
                )
                .unwrap();
            }
            let aborted = match written {
                Written::Headers => shared
                    .poll(
                        borrow,
                        HeadersFrame(ok())
                            .encode_into(stream.send.part_mut::<hatate_connection::Http>()),
                    )
                    .map(is_aborted),
                Written::Data => shared
                    .poll(
                        borrow,
                        Data(*b"hello")
                            .encode_into(stream.send.part_mut::<hatate_connection::Http>()),
                    )
                    .map(is_aborted),
                Written::Buffered => {
                    let sink = stream
                        .send
                        .part_mut::<hatate_connection::Http>()
                        .data_frame_writer();
                    let mut buffer = pin!(UnitWriteBuffer::new(sink, [0_u8; 5]).unwrap());
                    let write = buffer.as_mut().write_all(&b"hello world"[..], ());
                    shared.poll(borrow, write).map(|written| written.is_err())
                }
                Written::Unmeasured => shared
                    .poll(
                        borrow,
                        Data(silent(None))
                            .encode_into(stream.send.part_mut::<hatate_connection::Http>()),
                    )
                    .map(is_aborted),
            };
            aborted.is_some_and(|aborted| {
                assert!(aborted);
                assert_both_aborted(&peer);
                true
            })
        });
    }
}

fn is_aborted<T, W, R, E>(written: Result<T, WriteRequestStreamError<W, R, E>>) -> bool {
    matches!(
        written,
        Err(WriteRequestStreamError::RequestAborted {
            source: hatate_connection::RequestAbortedError {
                reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
            }
        })
    )
}

/// The abort comes as the connection is told of the final response, which it
/// takes the place of.
#[test]
fn an_abort_as_a_response_is_decoded_is_reported_at_once() {
    at_each_borrow(Role::Client, |case, shared, borrow| {
        let (mut stream, peer) = requesting_on(case, shared.clone(), OK);
        shared.left.set(Some(borrow));
        let read = poll(
            stream
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        );
        if shared.left.take().is_some() {
            assert!(matches!(read, Poll::Ready(Ok(Some(_)))));
            return false;
        }
        assert_both_aborted(&peer);
        assert!(matches!(
            read,
            Poll::Ready(Err(ReadRequestStreamError::RequestAborted {
                source: hatate_connection::RequestAbortedError {
                    reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                }
            }))
        ));
        true
    });
}

#[test]
fn an_abort_amid_a_finish_is_found() {
    let mut found = 0;
    loop {
        let mut case = Case::new(Role::Server);
        let shared = Interrupted::on(&case);
        let (mut stream, peer) = responding_on(&mut case, shared.clone(), 64);
        complete(
            &mut case.driver,
            HeadersFrame(ok()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        shared.left.set(Some(found));
        let finished = stream.send.take::<hatate_connection::Http>().value.finish();
        if shared.left.take().is_some() {
            assert!(finished.is_ok());
            break;
        }
        match finished {
            Ok(()) => {}
            Err(hatate_connection::FinishRequestStreamError::RequestAborted {
                source:
                    hatate_connection::RequestAbortedError {
                        reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics,
                    },
            }) => {
                assert_both_aborted(&peer);
            }
            Err(error) => panic!("unexpected error: {error:?}"),
        }
        found += 1;
    }
    assert_ne!(found, 0, "finishing borrows the connection");
}

/// Polls `operation` once, which waits. `more` then lets it complete, or it
/// is dropped when there is no more. The task it left is not woken by an
/// abort after that.
fn over<F: Future>(operation: F, more: Option<&dyn Fn()>) -> Arc<Wakes> {
    let mut operation = pin!(operation);
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(wakes.clone());
    let mut cx = Context::from_waker(&waker);
    assert!(operation.as_mut().poll(&mut cx).is_pending());
    if let Some(more) = more {
        more();
        assert!(operation.as_mut().poll(&mut cx).is_ready());
    }
    wakes
}

/// An abort does not wake the task of `wakes`, for which nothing waits: the
/// layer drops the waker it had with `settle_layer`.
fn assert_forgotten(case: &mut Case, wakes: &Arc<Wakes>, settle_layer: impl FnOnce()) {
    settle_layer();
    let before = wakes.0.load(Ordering::Relaxed);
    case.receive_datagram();
    assert_eq!(wakes.0.load(Ordering::Relaxed), before);
}

#[test]
fn the_waker_of_a_read_that_is_over_is_dropped() {
    for completes in [false, true] {
        let (mut case, mut stream, peer) = requesting(&[]);
        let more = || peer.send.write(OK);
        let wakes = over(
            stream
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
            completes.then_some(&more),
        );
        assert_forgotten(&mut case, &wakes, more);

        // The data stream, at the head of the next frame.
        let (mut case, mut stream, peer) = requesting(OK);
        read_head(&mut case, &mut stream);
        let more = || peer.send.write(&[0, 1, b'a']);
        let mut reader = pin!(
            stream
                .receive
                .take::<hatate_connection::Http>()
                .value
                .into_data_stream()
                .unwrap()
        );
        let wakes = {
            let mut data = reader.as_mut();
            over(data.as_mut().read_chunk(MOST), completes.then_some(&more))
        };
        if completes {
            assert_forgotten(&mut case, &wakes, || {});
        }
    }
}

#[test]
fn the_waker_of_a_payload_read_is_dropped_by_the_end_of_the_next_read() {
    for completes in [false, true] {
        let (mut case, mut stream, peer) = requesting(&[1, 3, 0, 0, 0xd9, 0, 2]);
        read_head(&mut case, &mut stream);
        let frame = complete(
            &mut case.driver,
            stream
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        );
        let Ok(Some(RequestStreamFrame::Data(mut payload))) = frame else {
            panic!("expected DATA");
        };
        let more = || peer.send.write(b"a");
        let wakes = over(payload.read_chunk(MOST), completes.then_some(&more));
        if !completes {
            more();
            assert!(poll(payload.read_chunk(MOST)).is_ready());
        }
        assert_forgotten(&mut case, &wakes, || {});
    }
}

#[test]
fn the_waker_of_a_payload_read_is_dropped_when_the_stream_cuts_the_frame_short() {
    let (mut case, mut stream, peer) = requesting(&[1, 3, 0, 0, 0xd9, 0, 2]);
    read_head(&mut case, &mut stream);
    let frame = complete(
        &mut case.driver,
        stream
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    let Ok(Some(RequestStreamFrame::Data(mut payload))) = frame else {
        panic!("expected DATA");
    };
    let more = || peer.send.end();
    let wakes = over(payload.read_chunk(MOST), Some(&more));
    assert_eq!(Arc::strong_count(&wakes), 1);
}

#[test]
fn the_waker_of_a_write_that_is_over_is_dropped() {
    for written in WRITES {
        let room = if written == Written::Headers {
            2
        } else {
            OK.len() + 1
        };
        let (mut case, mut stream, peer) = responding(room);
        if written != Written::Headers {
            complete(
                &mut case.driver,
                HeadersFrame(ok()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
            )
            .unwrap();
        }
        let wakes = match written {
            Written::Headers => over(
                HeadersFrame(ok()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
                None,
            ),
            Written::Data => over(
                Data(*b"hello").encode_into(stream.send.part_mut::<hatate_connection::Http>()),
                None,
            ),
            Written::Buffered => {
                let sink = stream
                    .send
                    .part_mut::<hatate_connection::Http>()
                    .data_frame_writer();
                let mut buffer = pin!(UnitWriteBuffer::new(sink, [0_u8; 5]).unwrap());
                over(buffer.as_mut().write_all(&b"hello world"[..], ()), None)
            }
            Written::Unmeasured => over(
                Data(silent(None)).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
                None,
            ),
        };
        assert_forgotten(&mut case, &wakes, || peer.receive.grant_write(1));
    }
}

#[test]
fn forbidding_datagrams_wakes_both_ends_after_a_datagram() {
    let mut case = Case::new(Role::Server);
    let shared = case.shared.clone();
    let (stream, peer): (Stream<Server>, Peer) = accept_undecided(&mut case, shared);
    peer.receive.limit_new_response(0);
    // The component of the datagrams decides while the rest of its end reads.
    let Removed {
        value: datagrams,
        rest,
    } = stream.receive.take::<hatate_connection_datagram::Part>();
    let (mut reader, mut writer) = (rest.into_only(), stream.send);
    case.receive_datagram();
    let (reading, writing) = (Arc::new(Wakes::default()), Arc::new(Wakes::default()));
    let mut read = pin!(reader.next_frame::<Headers>());
    let mut write =
        pin!(HeadersFrame(ok()).encode_into(writer.part_mut::<hatate_connection::Http>()));
    let polled = read
        .as_mut()
        .poll(&mut Context::from_waker(&Waker::from(reading.clone())));
    assert!(polled.is_pending());
    let polled = write
        .as_mut()
        .poll(&mut Context::from_waker(&Waker::from(writing.clone())));
    assert!(polled.is_pending());
    datagrams.forbid_datagrams().unwrap();
    // By the stream that the connection aborted, and the write by the
    // connection too.
    let woken = [&reading, &writing].map(|wakes| wakes.0.load(Ordering::Relaxed));
    assert_eq!(woken, [1, 2]);
    assert!(matches!(
        poll(read),
        Poll::Ready(Err(ReadRequestStreamError::RequestAborted {
            source: hatate_connection::RequestAbortedError {
                reason: hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
            }
        }))
    ));
    assert!(poll(write).map(is_aborted) == Poll::Ready(true));
    assert_eq!(peer.send.stopped(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(peer.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
}

/// The connection keeps one waker for a write, however often it is polled,
/// and lets go of it with the sending end when the write was never dropped.
#[test]
fn the_connection_keeps_one_waker_until_the_sending_side_closes() {
    let (mut case, mut stream, peer) = responding(64);
    complete(
        &mut case.driver,
        HeadersFrame(ok()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(wakes.clone());
    let mut write =
        Box::pin(Data(silent(None)).encode_into(stream.send.part_mut::<hatate_connection::Http>()));
    let alone = Arc::strong_count(&wakes);
    for _ in 0..2 {
        let polled = write.as_mut().poll(&mut Context::from_waker(&waker));
        assert!(polled.is_pending());
        assert_eq!(Arc::strong_count(&wakes), alone + 1);
    }
    std::mem::forget(write);
    drop(stream.send);
    assert_eq!(Arc::strong_count(&wakes), alone);
    assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
    assert!(peer.receive.reset_code().is_some());
}
