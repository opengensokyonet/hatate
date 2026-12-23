//! When the connection has the waker of a read or a write: from before the
//! operation looks for an abort a last time, until it does not wait any more.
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

impl SharedConnection for Interrupted {
    type Choices = LayerChoices<MemoryLayer>;
    type Composition = Datagrams;

    fn with<R>(&self, op: impl FnOnce(&mut ConnectionDriver<Datagrams>) -> R) -> R {
        match self.left.get() {
            Some(0) => {
                self.left.set(None);
                self.peer
                    .send_datagram(Bytes::from_static(&[0, b'x']))
                    .unwrap();
                self.shared
                    .with(|driver| assert!(poll(Pin::new(driver)).is_pending()));
            }
            Some(left) => self.left.set(Some(left - 1)),
            None => {}
        }
        self.shared.with(op)
    }
}

impl Interrupted {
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
        let shared = Interrupted {
            shared: case.shared.clone(),
            peer: Rc::new(case.peer.clone()),
            left: Rc::default(),
        };
        if !run(&mut case, shared, borrow) {
            break;
        }
        borrow += 1;
    }
    assert_ne!(borrow, 0, "the operation leaves its waker");
}

#[test]
fn an_abort_just_before_a_read_leaves_its_waker_is_found() {
    for (bytes, heads) in [(&[][..], 0), (&OK[..4], 0), (OK, 1)] {
        at_each_borrow(Role::Client, |case, shared, borrow| {
            let (mut stream, peer) = requesting_on(case, shared.clone(), bytes);
            for _ in 0..heads {
                read_head(case, &mut stream);
            }
            let read = shared.poll(borrow, stream.receive.next_frame::<RequestStreamFrame<_>>());
            read.is_some_and(|read| {
                assert!(matches!(
                    read,
                    Err(ReadRequestStreamError::DatagramWithoutSemantics)
                ));
                assert_both_aborted(&peer);
                true
            })
        });
    }
}

#[test]
fn an_abort_just_before_a_payload_read_leaves_its_waker_is_found() {
    at_each_borrow(Role::Client, |case, shared, borrow| {
        let bytes = &[1, 3, 0, 0, 0xd9, 0, 5];
        let (mut stream, peer) = requesting_on(case, shared.clone(), bytes);
        read_head(case, &mut stream);
        let frame = complete(
            &mut case.driver,
            stream.receive.next_frame::<RequestStreamFrame<_>>(),
        );
        let Ok(Some(RequestStreamFrame::Data(Data(mut payload)))) = frame else {
            panic!("expected DATA");
        };
        let read = shared.poll(borrow, payload.read_chunk_unpin(MOST));
        read.is_some_and(|read| {
            assert!(matches!(
                read,
                Err(PayloadError::Host {
                    source: ReadRequestStreamError::DatagramWithoutSemantics
                })
            ));
            assert_both_aborted(&peer);
            true
        })
    });
}

#[test]
fn an_abort_just_before_a_data_stream_read_leaves_its_waker_is_found() {
    // At the head of the next frame, and in the payload.
    for more in [&[][..], &[0, 5]] {
        at_each_borrow(Role::Client, |case, shared, borrow| {
            let bytes = [&[1, 3, 0, 0, 0xd9, 0, 1, b'a'][..], more].concat();
            let (mut stream, peer) = requesting_on(case, shared.clone(), &bytes);
            read_head(case, &mut stream);
            let mut reader = pin!(stream.receive.into_data_stream_reader());
            let mut data = pin!(reader.as_mut().data_stream());
            let Poll::Ready(Ok(Some(_))) = poll(data.as_mut().read_chunk(MOST)) else {
                panic!("expected an octet");
            };
            let read = shared.poll(borrow, data.as_mut().read_chunk(MOST));
            read.is_some_and(|read| {
                assert!(matches!(
                    read,
                    Err(ReadRequestStreamError::DatagramWithoutSemantics)
                ));
                assert_both_aborted(&peer);
                true
            })
        });
    }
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
                complete(&mut case.driver, stream.send.write_headers(ok())).unwrap();
            }
            let aborted = match written {
                Written::Headers => shared
                    .poll(borrow, stream.send.write_headers(ok()))
                    .map(is_aborted),
                Written::Data => shared
                    .poll(borrow, stream.send.write_data(*b"hello"))
                    .map(is_aborted),
                Written::Buffered => {
                    let sink = stream.send.data_frame_writer();
                    let mut buffer = pin!(UnitWriteBuffer::new(sink, [0_u8; 5]).unwrap());
                    let write = buffer.as_mut().write_all(&b"hello world"[..], ());
                    shared.poll(borrow, write).map(|written| written.is_err())
                }
                Written::Unmeasured => shared
                    .poll(borrow, stream.send.write_data(silent(None)))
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

fn is_aborted<W, R, E>(written: Result<(), WriteRequestStreamError<W, R, E>>) -> bool {
    matches!(
        written,
        Err(WriteRequestStreamError::DatagramWithoutSemantics)
    )
}

/// The frame was read before the abort: it is given, and the next read
/// reports the abort.
#[test]
fn an_abort_as_a_head_is_decoded_leaves_the_head() {
    let mut given = 0;
    for borrow in 0.. {
        let mut case = Case::new(Role::Client);
        let shared = Interrupted {
            shared: case.shared.clone(),
            peer: Rc::new(case.peer.clone()),
            left: Rc::default(),
        };
        let (mut stream, peer) = requesting_on(&mut case, shared.clone(), OK);
        shared.left.set(Some(borrow));
        let read = poll(stream.receive.next_frame::<RequestStreamFrame<_>>());
        if shared.left.take().is_some() {
            assert!(matches!(read, Poll::Ready(Ok(Some(_)))));
            break;
        }
        assert_both_aborted(&peer);
        let error = match read {
            Poll::Ready(Ok(Some(_))) => {
                given += 1;
                poll(stream.receive.next_frame::<RequestStreamFrame<_>>()).map(Result::err)
            }
            other => other.map(Result::err),
        };
        assert!(matches!(
            error,
            Poll::Ready(Some(ReadRequestStreamError::DatagramWithoutSemantics))
        ));
    }
    assert_ne!(given, 0, "decoding the head borrows the connection");
}

#[test]
fn an_abort_amid_a_finish_is_found() {
    let mut found = 0;
    loop {
        let mut case = Case::new(Role::Server);
        let shared = Interrupted {
            shared: case.shared.clone(),
            peer: Rc::new(case.peer.clone()),
            left: Rc::default(),
        };
        let (mut stream, peer) = responding_on(&mut case, shared.clone(), 64);
        complete(&mut case.driver, stream.send.write_headers(ok())).unwrap();
        shared.left.set(Some(found));
        let finished = stream.send.finish();
        if shared.left.take().is_some() {
            assert!(finished.is_ok());
            break;
        }
        match finished {
            Ok(()) => {}
            Err(hatate_connection::FinishRequestStreamError::DatagramWithoutSemantics) => {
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
            stream.receive.next_frame::<RequestStreamFrame<_>>(),
            completes.then_some(&more),
        );
        assert_forgotten(&mut case, &wakes, more);

        // The data stream, at the head of the next frame.
        let (mut case, mut stream, peer) = requesting(OK);
        read_head(&mut case, &mut stream);
        let more = || peer.send.write(&[0, 1, b'a']);
        let mut reader = pin!(stream.receive.into_data_stream_reader());
        let wakes = {
            let mut data = pin!(reader.as_mut().data_stream());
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
            stream.receive.next_frame::<RequestStreamFrame<_>>(),
        );
        let Ok(Some(RequestStreamFrame::Data(Data(mut payload)))) = frame else {
            panic!("expected DATA");
        };
        let more = || peer.send.write(b"a");
        let wakes = over(payload.read_chunk_unpin(MOST), completes.then_some(&more));
        if !completes {
            more();
            assert!(poll(payload.read_chunk_unpin(MOST)).is_ready());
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
        stream.receive.next_frame::<RequestStreamFrame<_>>(),
    );
    let Ok(Some(RequestStreamFrame::Data(Data(mut payload)))) = frame else {
        panic!("expected DATA");
    };
    let more = || peer.send.end();
    let wakes = over(payload.read_chunk_unpin(MOST), Some(&more));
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
            complete(&mut case.driver, stream.send.write_headers(ok())).unwrap();
        }
        let wakes = match written {
            Written::Headers => over(stream.send.write_headers(ok()), None),
            Written::Data => over(stream.send.write_data(*b"hello"), None),
            Written::Buffered => {
                let sink = stream.send.data_frame_writer();
                let mut buffer = pin!(UnitWriteBuffer::new(sink, [0_u8; 5]).unwrap());
                over(buffer.as_mut().write_all(&b"hello world"[..], ()), None)
            }
            Written::Unmeasured => over(stream.send.write_data(silent(None)), None),
        };
        assert_forgotten(&mut case, &wakes, || peer.receive.grant_write(1));
    }
}

#[test]
fn the_wakers_are_dropped_once_the_request_has_semantics() {
    for declaration in [DatagramDeclaration::Use, DatagramDeclaration::Defer] {
        let mut case = Case::new(Role::Server);
        let shared = case.shared.clone();
        let (mut stream, peer) = accept(&mut case, shared);
        peer.receive.limit_new_response(0);
        let receiver = stream.receive.datagram_receiver().unwrap();
        let (reading, writing) = (Arc::new(Wakes::default()), Arc::new(Wakes::default()));
        let mut read = pin!(stream.receive.next_frame::<RequestStreamFrame<_>>());
        let mut write = pin!(stream.send.write_headers(ok()));
        let polled = read
            .as_mut()
            .poll(&mut Context::from_waker(&Waker::from(reading.clone())));
        assert!(polled.is_pending());
        let polled = write
            .as_mut()
            .poll(&mut Context::from_waker(&Waker::from(writing.clone())));
        assert!(polled.is_pending());
        let holders = || (Arc::strong_count(&reading), Arc::strong_count(&writing));
        let (reader, writer) = holders();
        receiver.declare(declaration).unwrap();
        assert_eq!(holders(), (reader - 1, writer - 1));
    }
}

#[test]
fn a_declaration_of_no_semantics_wakes_both_ends_after_a_datagram() {
    let mut case = Case::new(Role::Server);
    let shared = case.shared.clone();
    let (mut stream, peer): (_, Peer) = accept(&mut case, shared);
    peer.receive.limit_new_response(0);
    let receiver = stream.receive.datagram_receiver().unwrap();
    case.receive_datagram();
    let (reading, writing) = (Arc::new(Wakes::default()), Arc::new(Wakes::default()));
    let mut read = pin!(stream.receive.next_frame::<RequestStreamFrame<_>>());
    let mut write = pin!(stream.send.write_headers(ok()));
    let polled = read
        .as_mut()
        .poll(&mut Context::from_waker(&Waker::from(reading.clone())));
    assert!(polled.is_pending());
    let polled = write
        .as_mut()
        .poll(&mut Context::from_waker(&Waker::from(writing.clone())));
    assert!(polled.is_pending());
    receiver
        .declare(DatagramDeclaration::WithoutSemantics)
        .unwrap();
    // By the connection, and by the stream that it aborted.
    for wakes in [&reading, &writing] {
        assert_eq!(wakes.0.load(Ordering::Relaxed), 2);
    }
    assert!(matches!(
        poll(read),
        Poll::Ready(Err(ReadRequestStreamError::DatagramWithoutSemantics))
    ));
    assert!(poll(write).map(is_aborted) == Poll::Ready(true));
    assert_eq!(peer.send.stopped(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(peer.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
}
