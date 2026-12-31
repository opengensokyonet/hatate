//! The end of the connection wakes a write that waits for its payload or for
//! room in the stream, on a connection whose part tracks the request streams.
use std::{
    cell::Cell,
    sync::{Arc, atomic::Ordering},
};

use nitori_io::{adapters::UnitWriteBuffer, calls::WriteAllError, prelude::*};

use super::{
    waiting::{Wakes, ok, responding, silent},
    *,
};

/// Ends the connection of `case`: what it then says of its end.
fn finish(case: Case, end: End) -> ConnectionEnd {
    let Case {
        shared, mut driver, ..
    } = case;
    match end {
        End::Close => {
            let code = ErrorCode::H3_NO_ERROR;
            ConnectionHandle::new(shared).unwrap().close(code).unwrap();
            assert!((0..50).any(|_| poll(&mut driver).is_ready()));
            ConnectionEnd::Closed { code }
        }
        End::DriverDropped => {
            drop(driver);
            ConnectionEnd::DriverDropped
        }
    }
}

#[test]
fn a_write_that_waits_for_its_payload_is_woken_once_by_the_end_and_fails_with_it() {
    for length in [Some(5), None] {
        for end in [End::Close, End::DriverDropped] {
            // The room of the stream is enough: only the payload is waited for.
            let (mut case, mut stream, _peer) = responding(64);
            complete(
                &mut case.driver,
                HeadersFrame(ok()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
            )
            .unwrap();
            let wakes = Arc::new(Wakes::default());
            let waker = Waker::from(wakes.clone());
            let mut write = pin!(
                Data(silent(length)).encode_into(stream.send.part_mut::<hatate_connection::Http>())
            );
            assert!(
                write
                    .as_mut()
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            let cause = finish(case, end);
            assert_eq!(wakes.0.load(Ordering::Relaxed), 1, "{length:?}");
            assert!(
                matches!(
                    poll(write),
                    Poll::Ready(Err(WriteRequestStreamError::ConnectionEnded { source }))
                        if source.end == cause
                ),
                "{length:?}"
            );
            drop(waker);
            assert_eq!(Arc::strong_count(&wakes), 1, "{length:?}");
        }
    }
}

/// What `write` gives, which waits until the connection of `case` ends, and
/// what the connection says of its end.
fn woken_by_the_end<F: Future>(case: Case, end: End, write: F) -> (F::Output, ConnectionEnd) {
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(wakes.clone());
    let mut write = pin!(write);
    assert!(
        write
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );
    let cause = finish(case, end);
    // The layer and the connection may each wake it.
    assert_ne!(wakes.0.load(Ordering::Relaxed), 0);
    match poll(write) {
        Poll::Ready(output) => (output, cause),
        Poll::Pending => panic!("the write still waits"),
    }
}

#[test]
fn a_write_that_waits_for_room_is_woken_by_the_end_and_fails_with_it() {
    for end in [End::Close, End::DriverDropped] {
        // Part of the HEADERS frame fits.
        let (case, mut stream, _peer) = responding(2);
        let (written, cause) = woken_by_the_end(
            case,
            end,
            HeadersFrame(ok()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
        );
        assert!(matches!(
            written,
            Err(WriteRequestStreamError::ConnectionEnded { source }) if source.end == cause
        ));

        // All of it, and part of the DATA frame.
        let (mut case, mut stream, _peer) = responding(OK.len() + 1);
        complete(
            &mut case.driver,
            HeadersFrame(ok()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        let (written, cause) = woken_by_the_end(
            case,
            end,
            Data(*b"hello").encode_into(stream.send.part_mut::<hatate_connection::Http>()),
        );
        assert!(matches!(
            written,
            Err(WriteRequestStreamError::ConnectionEnded { source }) if source.end == cause
        ));

        let (mut case, mut stream, _peer) = responding(OK.len() + 1);
        complete(
            &mut case.driver,
            HeadersFrame(ok()).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        let sink = stream
            .send
            .part_mut::<hatate_connection::Http>()
            .data_frame_writer();
        let mut buffer = pin!(UnitWriteBuffer::new(sink, [0_u8; 5]).unwrap());
        let write = buffer.as_mut().write_all(&b"hello world"[..], ());
        let (written, cause) = woken_by_the_end(case, end, write);
        assert!(matches!(
            written,
            Err(WriteAllError::Receiver {
                source: WriteRequestStreamError::ConnectionEnded { source },
                ..
            }) if source.end == cause
        ));
    }
}

/// A connection whose driver is dropped right before one borrow of it, as
/// another thread could drop it.
#[derive(Clone)]
struct DroppedAt {
    shared: Shared,
    driver: Rc<RefCell<Option<Driving>>>,
    /// The borrows left before that, if it is to come.
    left: Rc<Cell<Option<usize>>>,
}

impl nitori_sync::MutState for DroppedAt {
    type State = ConnectionCore<Datagrams>;
    fn with_mut<U>(&mut self, f: impl FnOnce(&mut Self::State) -> U) -> U {
        nitori_sync::SharedState::with(self, f)
    }
}
impl nitori_sync::SharedState for DroppedAt {
    fn with<R>(&self, op: impl FnOnce(&mut ConnectionCore<Datagrams>) -> R) -> R {
        match self.left.get() {
            Some(0) => {
                self.left.set(None);
                drop(self.driver.borrow_mut().take());
            }
            Some(left) => self.left.set(Some(left - 1)),
            None => {}
        }
        nitori_sync::SharedState::with(&self.shared, op)
    }
}

#[test]
fn an_end_just_before_a_write_leaves_its_waker_is_found() {
    for length in [Some(5), None] {
        for borrow in 0.. {
            let mut case = Case::new(Role::Client);
            let shared = DroppedAt {
                shared: case.shared.clone(),
                driver: Rc::default(),
                left: Rc::default(),
            };
            let (mut stream, _peer) = case.open(shared.clone());
            *shared.driver.borrow_mut() = Some(case.driver);
            shared.left.set(Some(borrow));
            // Dropping the write borrows the connection as well.
            let mut write = pin!(
                Data(silent(length)).encode_into(stream.send.part_mut::<hatate_connection::Http>())
            );
            let written = poll(write.as_mut());
            if shared.left.take().is_some() {
                assert!(written.is_pending());
                assert_ne!(borrow, 0, "the write leaves its waker");
                break;
            }
            assert!(
                matches!(
                    written,
                    Poll::Ready(Err(WriteRequestStreamError::ConnectionEnded { source }))
                        if source.end == ConnectionEnd::DriverDropped
                ),
                "{length:?}, borrow {borrow}"
            );
        }
    }
}
