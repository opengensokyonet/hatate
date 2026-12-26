//! Writes of DATA that wait for the application, not for the stream: for the
//! length of the payload, or for its octets. The end of the connection wakes
//! them, and they and the writes after them fail with it.
use alloc::{boxed::Box, format, rc::Rc, sync::Arc};
use core::{
    cell::Cell,
    fmt::Debug,
    future::poll_fn,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};

use hatate_wire::error_code::ErrorCode;
use nitori_call::ReceiverAccess;
use nitori_codec::{EncodeInto as _, EncodeOn};
use nitori_io::{
    Combine, Write,
    calls::{WriteAllError, WriteAllExt as _},
};

use super::{scripted::ready, tracked::Counter, *};
use crate::{
    ConnectionHandle, FinishRequestStreamError, Server, WriteRequestStreamError,
    error::ConnectionEnd,
    quic::QuicLayer as _,
    request_stream::tests::written::{Told, data, response, trailers},
    test_support::{MemoryWriteError, closed_by_peer},
};

type Writer = RequestStreamWriter<Send<Server>>;
type WriteError<L, E> = WriteRequestStreamError<MemoryWriteError, L, E>;

/// What a payload waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum For {
    /// Its length, before the frame begins.
    Length,
    /// Its octets, once the head of the frame is written.
    Octets,
}

const WAITS: [For; 2] = [For::Length, For::Octets];

/// The octets that a payload tells as its length.
const LENGTH: usize = 5;

/// Encodes `octets` once `come` is set, and wakes nothing then.
pub(super) struct Late {
    come: Rc<Cell<bool>>,
    octets: &'static [u8],
}

impl<'x, S> EncodeOn<&'x mut S> for Late
where
    S: ReceiverAccess<Family: Write<(), Report: Combine>>,
{
    type Output = ();
    type Error = WriteAllError<<S::Family as Write<()>>::Error>;
    type EncodingOn = impl Future<Output = Result<(), Self::Error>>;

    fn encode_on(self, io: &'x mut S) -> Self::EncodingOn {
        async move {
            poll_fn(|_| {
                if self.come.get() {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            io.write_all(self.octets, ()).await.map(drop)
        }
    }
}

/// A payload that waits for `waits` until `come` is set.
pub(super) fn late(
    waits: For,
    come: &Rc<Cell<bool>>,
    octets: &'static [u8],
) -> Told<Late, usize, !> {
    let there = Rc::new(Cell::new(true));
    let (length, octets_come) = match waits {
        For::Length => (come.clone(), there),
        For::Octets => (there, come.clone()),
    };
    let payload = Late {
        come: octets_come,
        octets,
    };
    Told::after(payload, length, Ok(LENGTH))
}

/// How the connection ends.
#[derive(Clone, Copy, Debug)]
enum End {
    Closed,
    ClosedByPeer,
    DriverDropped,
}

const ENDS: [End; 3] = [End::Closed, End::ClosedByPeer, End::DriverDropped];

impl End {
    /// Ends the connection this way: what it then says of its end.
    fn of(self, mut rig: Rig) -> ConnectionEnd {
        let code = ErrorCode::H3_NO_ERROR;
        let end = match self {
            Self::Closed => {
                ConnectionHandle::new(rig.shared.clone())
                    .close(code)
                    .unwrap();
                ConnectionEnd::Closed { code }
            }
            Self::ClosedByPeer => {
                rig.peer.close(code);
                ConnectionEnd::LayerEnded {
                    end: closed_by_peer(code),
                }
            }
            Self::DriverDropped => return ConnectionEnd::DriverDropped,
        };
        rig.settle();
        assert_eq!(rig.end.as_ref(), Some(&end));
        end
    }
}

/// A writer that wrote the head of a response.
fn responding() -> (Rig, Writer, Written) {
    let mut rig = Rig::new();
    let (http, written) = rig.http_send(Server, &RequestRecord::new());
    let mut writer = RequestStreamWriter::new(http);
    rig.run(HeadersFrame(response(200, &[])).encode_into(&mut writer))
        .unwrap();
    written.take();
    (rig, writer, written)
}

/// Polls `write`, which waits, once: the wakes of its task.
fn wait<F: Future>(write: Pin<&mut F>) -> Arc<Counter> {
    let counter = Arc::new(Counter::default());
    let waker = Waker::from(counter.clone());
    assert!(write.poll(&mut Context::from_waker(&waker)).is_pending());
    counter
}

fn assert_ended<T: Debug, L: Debug, E: Debug>(
    written: Result<T, WriteError<L, E>>,
    end: &ConnectionEnd,
    case: &str,
) {
    assert!(
        matches!(
            &written,
            Err(WriteRequestStreamError::ConnectionEnded { source }) if source.end == *end
        ),
        "{case}: {written:?}"
    );
}

/// Every later write fails with the end as well.
fn assert_later_ended(mut writer: Writer, end: &ConnectionEnd, case: &str) {
    for _ in 0..2 {
        let written = ready(Data(data(b"late")).encode_into(&mut writer));
        assert_ended(written, end, case);
        let written = ready(DataFrameHead { len: 1 }.encode_into(&mut writer)).map(drop);
        assert_ended::<_, !, !>(written, end, case);
        let written = ready(HeadersFrame(trailers(&[])).encode_into(&mut writer));
        assert_ended::<_, !, !>(written, end, case);
    }
    let finished = writer.finish();
    assert!(
        matches!(
            &finished,
            Err(FinishRequestStreamError::ConnectionEnded { source }) if source.end == *end
        ),
        "{case}: {finished:?}"
    );
}

#[test]
fn a_write_that_waits_for_its_payload_fails_when_the_connection_ends() {
    for waits in WAITS {
        for end in ENDS {
            let case = format!("{waits:?}, {end:?}");
            let (rig, mut writer, _written) = responding();
            let ended = {
                let payload = late(waits, &Rc::default(), b"hello");
                let mut write = pin!(Data(payload).encode_into(&mut writer));
                let first = wait(write.as_mut());
                let last = wait(write.as_mut());
                let ended = end.of(rig);
                assert_eq!((first.count(), last.count()), (0, 1), "{case}");
                assert_ended(ready(write), &ended, &case);
                assert_eq!(Arc::strong_count(&last), 1, "{case}: the waker is dropped");
                ended
            };
            assert_later_ended(writer, &ended, &case);
        }
    }
}

/// The payload comes once the connection ended, and before the write is polled
/// again. It has the octets that its length says, or fewer.
#[test]
fn a_payload_that_comes_after_the_end_of_the_connection_fails_with_it() {
    for waits in WAITS {
        for octets in [&b"hello"[..], b"hel", b""] {
            for end in ENDS {
                let case = format!("{waits:?}, {} octets, {end:?}", octets.len());
                let (rig, mut writer, _written) = responding();
                let come = Rc::default();
                let ended = {
                    let payload = late(waits, &come, octets);
                    let mut write = pin!(Data(payload).encode_into(&mut writer));
                    wait(write.as_mut());
                    let ended = end.of(rig);
                    come.set(true);
                    assert_ended(ready(write), &ended, &case);
                    ended
                };
                assert_later_ended(writer, &ended, &case);
            }
        }
    }
}

/// The payload fails to tell its length once the connection ended, and before
/// the write is polled again.
#[test]
fn a_length_that_fails_after_the_end_of_the_connection_fails_with_it() {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Unknown;

    let unknown = |come: &Rc<Cell<bool>>| {
        let payload = Late {
            come: come.clone(),
            octets: b"",
        };
        Told::after(payload, come.clone(), Err::<usize, _>(Unknown))
    };
    for end in ENDS {
        let case = format!("{end:?}");
        let (rig, mut writer, _written) = responding();
        let come = Rc::default();
        let ended = {
            let mut write = pin!(Data(unknown(&come)).encode_into(&mut writer));
            wait(write.as_mut());
            let ended = end.of(rig);
            come.set(true);
            assert_ended(ready(write), &ended, &case);
            ended
        };
        assert_later_ended(writer, &ended, &case);
    }

    // While the connection is there, nothing was written.
    let (mut rig, mut writer, written) = responding();
    let come = Rc::new(Cell::new(true));
    let failed = ready(Data(unknown(&come)).encode_into(&mut writer));
    assert!(
        matches!(
            failed,
            Err(WriteRequestStreamError::PayloadLengthUnknown { source: Unknown })
        ),
        "{failed:?}"
    );
    rig.run(Data(data(b"late")).encode_into(&mut writer))
        .unwrap();
    assert_eq!(written.take(), b"\x00\x04late");
}

/// While the connection is there, such a payload cuts the frame short.
#[test]
fn a_payload_that_comes_short_is_reported_while_the_connection_is_there() {
    for waits in WAITS {
        let (mut rig, mut writer, _written) = responding();
        let come = Rc::default();
        {
            let payload = late(waits, &come, b"hel");
            let mut write = pin!(Data(payload).encode_into(&mut writer));
            wait(write.as_mut());
            come.set(true);
            let written = ready(write);
            assert!(
                matches!(written, Err(WriteRequestStreamError::PayloadLength { .. })),
                "{written:?}"
            );
        }
        let later = rig.run(Data(data(b"late")).encode_into(&mut writer));
        assert!(
            matches!(later, Err(WriteRequestStreamError::Interrupted)),
            "{later:?}"
        );
    }
}

#[test]
fn a_payload_that_ends_the_connection_and_waits_fails_at_once() {
    /// Drops the connection, and waits.
    struct Ends(Option<Rig>);

    impl<'x, S> EncodeOn<&'x mut S> for Ends {
        type Output = ();
        type Error = !;
        type EncodingOn = impl Future<Output = Result<(), !>>;

        fn encode_on(mut self, _: &'x mut S) -> Self::EncodingOn {
            poll_fn(move |_| {
                drop(self.0.take());
                Poll::Pending
            })
        }
    }

    let (rig, mut writer, _written) = responding();
    let payload = Told::<_, _, !>::new(Ends(Some(rig)), Ok(LENGTH));
    let counter = Arc::new(Counter::default());
    let waker = Waker::from(counter.clone());
    let written =
        pin!(Data(payload).encode_into(&mut writer)).poll(&mut Context::from_waker(&waker));
    let Poll::Ready(written) = written else {
        panic!("nothing would wake the write");
    };
    assert_ended(written, &ConnectionEnd::DriverDropped, "in the payload");
    drop(waker);
    assert_eq!((counter.count(), Arc::strong_count(&counter)), (0, 1));
    assert_later_ended(writer, &ConnectionEnd::DriverDropped, "in the payload");
}

#[test]
fn the_connection_drops_the_waker_of_a_write_that_is_over() {
    for waits in WAITS {
        for completes in [false, true] {
            let (rig, mut writer, _written) = responding();
            let come = Rc::default();
            let counter = {
                let mut write =
                    Box::pin(Data(late(waits, &come, b"hello")).encode_into(&mut writer));
                let counter = wait(write.as_mut());
                assert_eq!(Arc::strong_count(&counter), 2, "the connection has it");
                if completes {
                    come.set(true);
                    ready(write).unwrap();
                }
                counter
            };
            assert_eq!(Arc::strong_count(&counter), 1, "{waits:?}, {completes}");
            drop(rig);
            assert_eq!(counter.count(), 0, "{waits:?}, {completes}");
        }
    }
}

/// The payload of a frame whose head was written, which the application writes
/// as it likes.
#[test]
fn a_sink_fails_with_the_end_of_the_connection() {
    for end in ENDS {
        let case = format!("{end:?}");
        let (rig, mut writer, _written) = responding();
        let mut sink = ready(DataFrameHead { len: 5 }.encode_into(&mut writer)).unwrap();
        ready(sink.write_all(&b"he"[..], ())).unwrap();
        let ended = end.of(rig);
        for _ in 0..2 {
            let written = ready(sink.write_all(&b"llo"[..], ()));
            let Err(WriteAllError::Receiver {
                source: WriteDataPayloadError::Writer { source },
                ..
            }) = written
            else {
                panic!("{case}: {written:?}");
            };
            assert_ended(Err::<(), _>(source), &ended, &case);
        }
        assert_later_ended(writer, &ended, &case);
    }
}
