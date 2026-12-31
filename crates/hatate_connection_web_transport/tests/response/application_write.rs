//! Application code runs outside the session borrow even when the
//! sending end is lent for just one poll.
use crate::{
    Rig, SUCCESS,
    common::{data_frame, poll},
    grant,
};
use core::{
    cell::Cell,
    pin::{Pin, pin},
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll, Waker},
};
use hatate_connection_web_transport::{
    SessionEnd, SessionEvent, TerminatedSessionError, WriteCapsuleError,
};
use hatate_wire_web_transport::WT_SESSION_GONE;
use iku_capsule::{Capsule, CapsuleType};
use nitori_call::ReceiverAccess;
use nitori_codec::EncodeOn;
use nitori_io::{
    KnownLen, Write,
    calls::{WriteAllError, WriteAllExt as _},
};

use sakuya_var_int::VarInt;
use std::{rc::Rc, sync::Arc, task::Wake};

fn ready() -> crate::Active {
    let rig = Rig::declared().establish();
    assert_eq!(rig.received.read_available(), SUCCESS);
    rig
}

fn kind() -> CapsuleType {
    CapsuleType::new(VarInt::from_u32(5))
}

#[test]
fn an_unpolled_write_leaves_the_turn_available_but_an_interrupted_one_ends_the_session() {
    for count in 1..6 {
        let rig = ready();
        let mut running = rig.session;
        let mut driver = pin!(running.driver);
        assert!(poll(driver.as_mut()).is_pending());
        drop(
            running
                .writer
                .write_capsule(Capsule::new(kind(), *b"x").unwrap()),
        );
        assert!(rig.received.read_available().is_empty());
        let wire = data_frame(b"\x05\x02ab");
        rig.window.borrow_mut().remaining = count;
        {
            let capsule = Capsule::new(kind(), *b"ab").unwrap();
            let mut current = pin!(running.writer.write_capsule(capsule));
            assert!(poll(current.as_mut()).is_pending());
            assert_eq!(rig.received.read_available(), &wire[..count]);
            assert!(rig.window.borrow().waiting.is_some());
        }
        assert_eq!(
            poll(driver.as_mut()),
            Poll::Ready(SessionEnd::WriteCancelled)
        );
        assert_eq!(rig.received.reset_code(), Some(WT_SESSION_GONE));
        assert_eq!(rig.request.stopped(), Some(WT_SESSION_GONE));
        assert!(matches!(
            poll(pin!(
                running
                    .writer
                    .write_capsule(Capsule::new(kind(), []).unwrap())
            )),
            Poll::Ready(Err(WriteCapsuleError::Terminated {
                source: TerminatedSessionError {
                    end: SessionEnd::WriteCancelled
                }
            }))
        ));
    }
}

#[test]
fn resuming_a_capsule_one_byte_at_a_time_does_not_replay_a_header_or_payload_byte() {
    let rig = ready();
    let mut running = rig.session;
    let wire = data_frame(b"\x05\x02ab");
    let capsule = Capsule::new(kind(), *b"ab").unwrap();
    let mut current = pin!(running.writer.write_capsule(capsule));
    assert!(poll(current.as_mut()).is_pending());
    assert!(rig.received.read_available().is_empty());
    for (index, &byte) in wire.iter().enumerate() {
        grant(&rig.window, 1);
        let step = poll(current.as_mut());
        assert_eq!(rig.received.read_available(), [byte]);
        assert_eq!(step.is_ready(), index + 1 == wire.len());
        assert!(!matches!(step, Poll::Ready(Err(_))));
    }
}

struct AfterWrite<F>(F);
impl<F> KnownLen for AfterWrite<F> {
    type Length = u64;
    fn known_len(&self) -> u64 {
        1
    }
}
impl<'a, A: ReceiverAccess<Family: Write<(), Report = ()>>, F: FnOnce()> EncodeOn<&'a mut A>
    for AfterWrite<F>
{
    type Output = u8;
    type Error = WriteAllError<<A::Family as Write<()>>::Error>;
    type EncodingOn = impl Future<Output = Result<Self::Output, Self::Error>>;
    fn encode_on(self, io: &'a mut A) -> Self::EncodingOn {
        async move {
            io.write_all(&b"z"[..], ()).await?;
            (self.0)();
            Ok(17)
        }
    }
}

#[test]
fn the_encoder_can_consume_an_event_from_the_same_session() {
    let rig = ready();
    let mut running = rig.session;
    rig.window.borrow_mut().remaining = usize::MAX;
    rig.request
        .write(&data_frame(&crate::common::drain_capsule()));
    assert!(poll(Pin::new(&mut running.driver)).is_pending());
    let payload = AfterWrite(|| {
        assert!(matches!(
            poll(pin!(running.reader.next_event())),
            Poll::Ready(Ok(SessionEvent::DrainRequested(_)))
        ));
    });
    let capsule = Capsule::new(kind(), payload).unwrap();
    let Poll::Ready(Ok(output)) = poll(pin!(running.writer.write_capsule(capsule))) else {
        panic!("the application write should have completed")
    };
    assert_eq!(output.payload, 17);
    assert_eq!(rig.received.read_available(), data_frame(b"\x05\x01z"));
    running.writer.finish().unwrap();
}

#[test]
fn dropping_the_resident_during_an_encoder_poll_resets_the_returned_sending_end() {
    let rig = ready();
    let running = rig.session;
    rig.window.borrow_mut().remaining = usize::MAX;
    let mut writer = running.writer;
    let capsule = Capsule::new(kind(), AfterWrite(|| drop(running.driver))).unwrap();
    assert!(matches!(
        poll(pin!(writer.write_capsule(capsule))),
        Poll::Ready(Err(WriteCapsuleError::Terminated {
            source: TerminatedSessionError {
                end: SessionEnd::DriverDropped
            }
        }))
    ));
    assert_eq!(rig.request.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(rig.received.reset_code(), Some(WT_SESSION_GONE));
}

#[test]
fn unwinding_an_encoder_returns_the_stream_and_cancels_the_write() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let rig = ready();
    let mut running = rig.session;
    rig.window.borrow_mut().remaining = usize::MAX;
    let capsule = Capsule::new(kind(), AfterWrite(|| panic!("application encoder"))).unwrap();
    assert!(
        catch_unwind(AssertUnwindSafe(|| {
            let _ = poll(pin!(running.writer.write_capsule(capsule)));
        }))
        .is_err()
    );
    assert_eq!(
        poll(Pin::new(&mut running.driver)),
        Poll::Ready(SessionEnd::WriteCancelled)
    );
    assert_eq!(rig.request.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(rig.received.reset_code(), Some(WT_SESSION_GONE));
}

#[test]
fn a_close_already_read_survives_driver_drop_while_the_writer_is_lent() {
    let rig = ready();
    let mut running = rig.session;
    let mut driver = running.driver;
    rig.window.borrow_mut().remaining = usize::MAX;
    let request = &rig.request;
    let payload = AfterWrite(move || {
        request.write(&data_frame(&crate::common::close_capsule(7, b"bye")));
        request.end();
        // The close and FIN are complete. The writer has yet to return.
        assert!(poll(Pin::new(&mut driver)).is_pending());
        drop(driver);
    });
    let capsule = Capsule::new(kind(), payload).unwrap();
    let written = poll(pin!(running.writer.write_capsule(capsule)));
    let Poll::Ready(Ok(SessionEvent::Closed(close))) = poll(pin!(running.reader.next_event()))
    else {
        panic!("lost the peer's close before the writer returned: {written:?}")
    };
    assert_eq!(close.application_error_code(), 7);
    assert_eq!(close.application_error_message(), "bye");
    assert!(matches!(
        written,
        Poll::Ready(Err(WriteCapsuleError::Terminated {
            source: TerminatedSessionError {
                end: SessionEnd::PeerClosed
            }
        }))
    ));
    assert!(rig.received.finished());
    assert_eq!(rig.received.reset_code(), None);
}

#[test]
fn dropping_a_loan_does_not_mask_driver_termination() {
    let rig = ready();
    let mut running = rig.session;
    let mut driver = running.driver;
    rig.window.borrow_mut().remaining = usize::MAX;
    rig.request
        .write(&data_frame(&crate::common::capsule(5, b"x")));
    assert!(poll(Pin::new(&mut driver)).is_pending());
    let Poll::Ready(Ok(SessionEvent::UninterpretedCapsuleReceived(loan))) =
        poll(pin!(running.reader.next_event()))
    else {
        panic!("expected the application capsule")
    };
    let payload = AfterWrite(move || {
        drop(loan);
        drop(driver);
    });
    let capsule = Capsule::new(kind(), payload).unwrap();
    let written = poll(pin!(running.writer.write_capsule(capsule)));
    assert!(
        matches!(
            written,
            Poll::Ready(Err(WriteCapsuleError::Terminated {
                source: TerminatedSessionError {
                    end: SessionEnd::DriverDropped
                }
            }))
        ),
        "unexpected cause: {written:?}"
    );
    assert_eq!(rig.request.stopped(), Some(WT_SESSION_GONE));
    assert_eq!(rig.received.reset_code(), Some(WT_SESSION_GONE));
}

#[test]
fn returning_the_writer_wakes_the_driver_after_it_saw_the_peers_fin() {
    let rig = ready();
    let mut running = rig.session;
    let mut driver = Pin::new(&mut running.driver);
    rig.window.borrow_mut().remaining = usize::MAX;
    let first = std::sync::Arc::new(crate::common::Signal::default());
    let latest = std::sync::Arc::new(crate::common::Signal::default());
    let payload = AfterWrite(|| {
        rig.request.end();
        assert!(first.poll(driver.as_mut()).is_pending());
        // An executor may handle the first notification before the
        // application returns from encoding its payload.
        assert!(latest.poll(driver.as_mut()).is_pending());
        let _ = latest.take();
    });
    let capsule = Capsule::new(kind(), payload).unwrap();
    let written = poll(pin!(running.writer.write_capsule(capsule)));
    assert!(matches!(
        written,
        Poll::Ready(Err(WriteCapsuleError::Terminated {
            source: TerminatedSessionError {
                end: SessionEnd::PeerClosed
            }
        }))
    ));
    assert!(latest.take(), "the driver is still waiting for the writer");
    assert_eq!(
        latest.poll(driver.as_mut()),
        Poll::Ready(SessionEnd::PeerClosed)
    );
    assert!(matches!(
        poll(pin!(running.reader.next_event())),
        Poll::Ready(Ok(SessionEvent::Closed(_)))
    ));
}

#[test]
fn a_handed_out_value_observes_the_same_cause_as_the_driver_on_close_cancellation() {
    use core::num::NonZeroUsize;
    use hatate_connection_web_transport::ReadCapsuleValueError;
    use iku_web_transport::{ApplicationErrorMessage, CloseSession};
    use nitori_io::ReadChunkHostExt as _;
    let rig = ready();
    let mut running = rig.session;
    rig.request
        .write(&data_frame(&crate::common::capsule(5, b"x")));
    let mut driver = Pin::new(&mut running.driver);
    assert!(poll(driver.as_mut()).is_pending());
    let Poll::Ready(Ok(SessionEvent::UninterpretedCapsuleReceived(mut capsule))) =
        poll(pin!(running.reader.next_event()))
    else {
        panic!("expected the application capsule")
    };
    let signal = std::sync::Arc::new(crate::common::Signal::default());
    let close = CloseSession::new(7, ApplicationErrorMessage::new("bye".to_owned()).unwrap());
    rig.window.borrow_mut().remaining = 1;
    let mut take = pin!(capsule.payload.read_chunk_unpin(NonZeroUsize::MIN));
    {
        let mut send = pin!(running.writer.close(&close));
        assert!(poll(send.as_mut()).is_pending());
        assert!(rig.window.borrow().waiting.is_some());
        // The close is irreversible but might still fail or be cancelled.
        assert!(
            signal.poll(take.as_mut()).is_pending(),
            "reported an end before the closing write had an outcome"
        );
    }
    assert!(signal.take());
    assert_eq!(
        poll(driver.as_mut()),
        Poll::Ready(SessionEnd::WriteCancelled)
    );
    assert!(matches!(
        signal.poll(take.as_mut()),
        Poll::Ready(Err(ReadCapsuleValueError::Terminated {
            source: TerminatedSessionError {
                end: SessionEnd::WriteCancelled
            }
        }))
    ));
}

// Reply with the byte read by the application, propagating the source's
// error through both the capsule encoder and the DATA writer.
struct Echo<'a>(
    hatate_connection_web_transport::CapsuleValue<
        'a,
        crate::Shared,
        hatate_connection::Server,
        hatate_connection_web_transport::LocalSession<crate::Shared, hatate_connection::Server>,
    >,
);

impl<'a, A: ReceiverAccess<Family: Write<(), Report = ()>>> EncodeOn<&'a mut A> for Echo<'_> {
    type Output = ();
    type Error = hatate_connection_web_transport::ReadCapsuleValueError<
        hatate_connection::test_support::MemoryReadError,
    >;
    type EncodingOn = impl Future<Output = Result<(), Self::Error>>;

    fn encode_on(mut self, io: &'a mut A) -> Self::EncodingOn {
        use core::num::NonZeroUsize;
        use nitori_io::ReadChunkHostExt as _;

        async move {
            let byte = self.0.read_chunk_unpin(NonZeroUsize::MIN).await?.unwrap();
            drop(self.0);
            assert!(io.write_all(byte.chunk, ()).await.is_ok());
            Ok(())
        }
    }
}

#[test]
fn writing_a_reply_keeps_the_read_error_that_ended_the_session() {
    use hatate_connection::{WriteRequestStreamError, quic::ResetStream as _};
    use hatate_connection_web_transport::ReadCapsuleValueError;
    use hatate_wire::error_code::ErrorCode;
    use iku_capsule::{EncodePayloadError, EncodeTlvError};

    let mut rig = ready();
    let mut running = rig.session;
    rig.window.borrow_mut().remaining = usize::MAX;
    // The next value will be read from the same input after the peer resets the
    // stream. It has not arrived: a QUIC layer may give what arrived before the
    // reset first.
    let bytes = crate::common::capsule(5, b"z");
    let frame = data_frame(&bytes);
    rig.request.write(&frame);
    rig.request.write(&frame[..frame.len() - 1]);
    assert!(poll(Pin::new(&mut running.driver)).is_pending());
    let Poll::Ready(Ok(SessionEvent::UninterpretedCapsuleReceived(first))) =
        poll(pin!(running.reader.next_event()))
    else {
        panic!("expected the first capsule")
    };
    assert!(matches!(
        poll(pin!(running.writer.write_capsule(first.map_payload(Echo)))),
        Poll::Ready(Ok(_))
    ));
    assert_eq!(rig.received.read_available(), data_frame(&bytes));
    assert!(poll(Pin::new(&mut running.driver)).is_pending());
    let Poll::Ready(Ok(SessionEvent::UninterpretedCapsuleReceived(input))) =
        poll(pin!(running.reader.next_event()))
    else {
        panic!("expected the application's capsule")
    };
    let reply = input.map_payload(Echo);
    rig.request.reset(ErrorCode::H3_REQUEST_CANCELLED);
    let result = poll(pin!(running.writer.write_capsule(reply)));
    let Poll::Ready(Err(WriteCapsuleError::Write {
        source:
            WriteRequestStreamError::Payload {
                source:
                    EncodeTlvError::Payload {
                        source:
                            EncodePayloadError::Value {
                                source: ReadCapsuleValueError::Read { source },
                            },
                    },
            },
    })) = result
    else {
        panic!("expected the original read failure, got {result:?}")
    };
    assert_eq!(
        crate::common::reset_code::<()>(Err(source)),
        ErrorCode::H3_REQUEST_CANCELLED,
    );
    assert_eq!(
        poll(Pin::new(&mut running.driver)),
        Poll::Ready(SessionEnd::ReadFailed)
    );
    assert_eq!(
        running.writer.abort(ErrorCode::H3_REQUEST_CANCELLED),
        Err(TerminatedSessionError {
            end: SessionEnd::ReadFailed
        })
    );
}

#[derive(Default)]
struct Count(AtomicUsize);

impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn a_driver_that_is_dropped_while_the_writer_is_lent_does_not_wake_its_task() {
    let rig = ready();
    let running = rig.session;
    rig.window.borrow_mut().remaining = usize::MAX;
    let mut driver = running.driver;
    let count = Arc::new(Count::default());
    let waker = Waker::from(count.clone());
    let polled = Pin::new(&mut driver).poll(&mut Context::from_waker(&waker));
    assert!(polled.is_pending());
    let at_drop = Rc::new(Cell::new(None));
    let mut writer = running.writer;
    let (seen, woken) = (at_drop.clone(), count.clone());
    let capsule = Capsule::new(
        kind(),
        AfterWrite(move || {
            drop(driver);
            seen.set(Some(woken.0.load(Ordering::Relaxed)));
        }),
    )
    .unwrap();
    assert!(matches!(
        poll(pin!(writer.write_capsule(capsule))),
        Poll::Ready(Err(WriteCapsuleError::Terminated {
            source: TerminatedSessionError {
                end: SessionEnd::DriverDropped
            }
        }))
    ));
    assert_eq!(at_drop.get(), Some(0));
    assert_eq!(count.0.load(Ordering::Relaxed), 0);
}

#[test]
fn cancellation_before_the_first_data_byte_withdraws_both_control_writes() {
    use iku_web_transport::{ApplicationErrorMessage, CloseSession};
    let rig = ready();
    let mut live = rig.session;
    let signal = Arc::new(crate::common::Signal::default());
    let close = CloseSession::new(7, ApplicationErrorMessage::new("bye".to_owned()).unwrap());
    {
        let mut drain = pin!(live.writer.request_drain());
        assert!(signal.poll(drain.as_mut()).is_pending());
    }
    assert_eq!(Arc::strong_count(&signal), 1);
    {
        let mut closing = pin!(live.writer.close(&close));
        assert!(signal.poll(closing.as_mut()).is_pending());
    }
    assert_eq!(Arc::strong_count(&signal), 1);
    assert!(rig.received.read_available().is_empty());
    assert_eq!(rig.request.stopped(), None);
    assert_eq!(rig.received.reset_code(), None);
    grant(&rig.window, 64);
    assert!(!signal.take());
    assert!(matches!(
        poll(pin!(live.writer.request_drain())),
        Poll::Ready(Ok(()))
    ));
    assert!(!rig.received.read_available().is_empty());
}
