//! The same for the start of a stream: the QUIC layer may wake the peer that
//! accepts or reads it, a task of the same thread, from the call that opens it
//! or writes its header.
use std::{
    cell::RefCell,
    num::NonZeroUsize,
    panic::{AssertUnwindSafe, catch_unwind},
    pin::{Pin, pin},
    rc::Rc,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
};

use hatate_connection::{SharedConnection as _, SharedConnectionDriver, quic::QuicLayer};
use hatate_connection_web_transport::{OpenError, StreamAccessError};
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::{StreamErrorCode, WT_SESSION_GONE};
use nitori_io::ReadChunkHostExt as _;
use sakuya_var_int::VarInt;

use super::{
    BORROW, GONE, WOKEN,
    common::{EstablishedPair, poll},
    quic::{Panicking, start},
    reset, wait,
};

/// Does once what the test asks for, when it is woken.
pub(super) struct Does;

thread_local! {
    pub(super) static WHAT: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

impl Wake for Does {
    fn wake(self: Arc<Self>) {
        if let Some(what) = WHAT.take() {
            what();
        }
    }
}

/// Has the peer do `what` when the client opens a stream.
fn when_it_opens<F: Future>(accepting: Pin<&mut F>, what: impl FnOnce() + 'static) {
    WHAT.set(Some(Box::new(what)));
    let waker = Waker::from(Arc::new(Does));
    let cx = &mut Context::from_waker(&waker);
    assert!(accepting.poll(cx).is_pending());
}

#[test]
fn the_header_of_a_stream_wakes_its_reader_outside_the_connection() {
    for taken in [1, 3] {
        let pair = EstablishedPair::new();
        let shared = pair.client.shared.clone();
        BORROW.set(Some(Rc::new(move || shared.with(|_| ()))));
        reset();
        let layer = pair.server.layer.clone();
        let mut accepting = pin!(QuicLayer::accept_unidirectional(&layer));
        let peer = layer.clone();
        when_it_opens(accepting.as_mut(), move || {
            let mut stream = peer.accept_unidirectional().expect("the client opened it");
            wait(0, pin!(stream.read_chunk_unpin(NonZeroUsize::MIN)));
            // The waker stays with the layer.
            core::mem::forget(stream);
        });
        pair.client.layer.limit_next_write(taken);
        let streams = pair.client_session.session.clone();
        assert!(poll(pin!(streams.open_unidirectional())).is_ready());
        assert_eq!(WOKEN.get(), [1, 0, 0]);
    }
}

/// How the application ends a stream before its header is whole.
#[derive(Clone, Copy, Debug)]
enum Ends {
    Finish,
    Reset,
    Drop,
    /// The session ends.
    Session,
}

#[test]
fn a_task_that_panics_at_the_header_of_a_stream_leaves_none_of_it_open() {
    for bidirectional in [false, true] {
        let pair = EstablishedPair::new();
        let streams = pair.client_session.session.clone();
        let layer = pair.server.layer.clone();
        let mut one = pin!(QuicLayer::accept_unidirectional(&layer));
        let mut both = pin!(QuicLayer::accept_bidirectional(&layer));
        let opened = Rc::new(RefCell::new(None));
        let what = {
            let (opened, layer) = (opened.clone(), layer.clone());
            move || {
                let (mut receive, send) = if bidirectional {
                    let pair = layer.accept_bidirectional().unwrap();
                    (pair.receive, Some(pair.send))
                } else {
                    (layer.accept_unidirectional().unwrap(), None)
                };
                {
                    let waker = Waker::from(Arc::new(Panicking::default()));
                    let cx = &mut Context::from_waker(&waker);
                    let read = pin!(receive.read_chunk_unpin(NonZeroUsize::MIN));
                    assert!(read.poll(cx).is_pending());
                }
                *opened.borrow_mut() = Some((receive, send));
            }
        };
        let open = if bidirectional {
            when_it_opens(both.as_mut(), what);
            catch_unwind(AssertUnwindSafe(|| {
                drop(poll(pin!(streams.open_bidirectional())));
            }))
        } else {
            when_it_opens(one.as_mut(), what);
            catch_unwind(AssertUnwindSafe(|| {
                drop(poll(pin!(streams.open_unidirectional())));
            }))
        };
        assert!(open.is_err(), "the panic goes on to the caller");
        let (receive, send) = opened.take().unwrap();
        assert_eq!(receive.reset_code(), Some(ErrorCode::H3_INTERNAL_ERROR));
        assert_eq!(receive.sending_handles(), 0);
        if let Some(send) = send {
            assert_eq!(send.stopped(), Some(ErrorCode::H3_INTERNAL_ERROR));
        }
    }
}

#[test]
fn what_follows_a_header_wakes_a_task_outside_the_connection() {
    for ends in [Ends::Finish, Ends::Reset, Ends::Drop, Ends::Session] {
        let pair = EstablishedPair::new();
        let streams = pair.client_session.session.clone();
        pair.client.layer.limit_next_write(1);
        let Poll::Ready(Ok(mut send)) = poll(pin!(streams.open_unidirectional())) else {
            panic!("the peer allows the stream");
        };
        let peer = pair.server.layer.accept_unidirectional().unwrap();
        let (mut reading, shared) = (peer.clone(), pair.client.shared.clone());
        // The write of the header wakes it as well, as nothing but this layer
        // does: it uses the connection at the end only.
        start(
            Box::pin(async move {
                while let Ok(Some(_)) = reading.read_chunk_unpin(NonZeroUsize::MIN).await {}
                shared.with(|_| ());
            }),
            true,
        );
        match ends {
            Ends::Finish => send.finish().unwrap(),
            Ends::Reset => send
                .reset_at(StreamErrorCode::new(1), VarInt::ZERO)
                .unwrap(),
            Ends::Drop => drop(send),
            Ends::Session => drop(pair.client_session),
        }
        let mut driver = SharedConnectionDriver::new(pair.client.shared.clone());
        // With nothing left to do but the header.
        assert!(poll(pin!(&mut driver)).is_pending());
        peer.grant_write(2);
        assert!(!GONE.get(), "{ends:?}: the header is not whole");
        assert!(poll(pin!(&mut driver)).is_pending());
        assert!(GONE.get(), "{ends:?}: the stream ended");
    }
}

#[test]
fn a_session_that_ends_while_a_stream_opens_leaves_the_header_to_the_driver() {
    for bidirectional in [false, true] {
        for taken in 0..3 {
            let pair = EstablishedPair::new();
            let streams = pair.client_session.session.clone();
            let mut session = Box::pin(pair.client_session);
            let end = move || {
                let mut session = session.as_mut();
                session
                    .writer
                    .abort(ErrorCode::H3_REQUEST_CANCELLED)
                    .unwrap();
            };
            pair.client.layer.limit_next_write(taken);
            let layer = &pair.server.layer;
            let (ended, peer) = if bidirectional {
                let mut accepting = pin!(QuicLayer::accept_bidirectional(layer));
                when_it_opens(accepting.as_mut(), end);
                let ended = is_ended(poll(pin!(streams.open_bidirectional())));
                let Poll::Ready(Ok(stream)) = poll(accepting) else {
                    panic!("the stream opened");
                };
                assert_eq!(stream.send.stopped(), Some(WT_SESSION_GONE));
                (ended, stream.receive)
            } else {
                let mut accepting = pin!(QuicLayer::accept_unidirectional(layer));
                when_it_opens(accepting.as_mut(), end);
                let ended = is_ended(poll(pin!(streams.open_unidirectional())));
                let Poll::Ready(Ok(stream)) = poll(accepting) else {
                    panic!("the stream opened");
                };
                (ended, stream)
            };
            assert!(ended);
            assert_eq!(peer.reset_code(), None);
            peer.grant_write(3);
            pair.client.poll_driver();
            assert_eq!(peer.read_available().len(), 3);
            assert_eq!(peer.reset_code(), Some(WT_SESSION_GONE));
            assert_eq!(peer.sending_handles(), 0);
        }
    }
}

fn is_ended<T, L, H, P>(opened: Poll<Result<T, OpenError<L, H, P>>>) -> bool {
    matches!(
        opened,
        Poll::Ready(Err(OpenError::Access {
            source: StreamAccessError::Ended { .. }
        }))
    )
}
