//! A stream header that the transport takes none of for now: what it then
//! refuses for good, and what the end of the session asks of it.
use super::super::*;
use hatate_connection::SharedConnectionDriver;
use hatate_connection_web_transport::Send;
use hatate_wire_web_transport::{StreamErrorCode, WT_SESSION_GONE};
use nitori_io::calls::WriteAllHostExt as _;
use sakuya_var_int::VarInt;

/// What a transport does with the next write that has bytes.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum Then {
    #[default]
    Waits,
    TakesNothing,
    Fails,
    Writes,
}

#[derive(Default)]
pub(crate) struct Script {
    then: Then,
    waiting: Option<Waker>,
    /// Runs inside the next write, as another thread could at that time.
    during: Option<Box<dyn FnOnce()>>,
    /// The sizes of the reliable resets asked for, refused ones too.
    pub(crate) resets: Vec<VarInt>,
    /// Dropped with the last handle of the stream, which all share the script.
    _let_go: OnDrop,
}

impl Script {
    /// The result of a write, unless the stream decides it.
    pub(crate) fn poll_write(
        &mut self,
        cx: &mut Context<'_>,
        has_bytes: bool,
    ) -> Option<Poll<Result<Option<WriteSegment<()>>, MemoryWriteError>>> {
        if let Some(during) = self.during.take() {
            during();
        }
        match self.then {
            _ if !has_bytes => None,
            Then::Waits => {
                self.waiting = Some(cx.waker().clone());
                Some(Poll::Pending)
            }
            Then::TakesNothing => Some(Poll::Ready(Ok(None))),
            Then::Fails => Some(Poll::Ready(Err(MemoryWriteError::LayerClosed))),
            Then::Writes => None,
        }
    }
}

struct Stalled {
    rig: Active,
    script: Rc<RefCell<Script>>,
    send: Send<Shared>,
    peer: MemoryReceiveStream,
}

/// An established session.
fn established() -> Active {
    let rig = Rig::declared().establish();
    while rig.peer.accept_unidirectional().is_some() {}
    rig
}

/// Opens a stream whose transport takes nothing of the header for now.
fn stalled(rig: &Active) -> (Rc<RefCell<Script>>, Send<Shared>, MemoryReceiveStream) {
    let script = Rc::new(RefCell::new(Script::default()));
    rig.window.borrow_mut().opened.script = Some(script.clone());
    let send = complete(
        &rig.driver,
        rig.session.session.clone().open_unidirectional(),
    )
    .unwrap();
    let peer = rig.peer.accept_unidirectional().unwrap();
    assert!(script.borrow().waiting.is_some());
    (script, send, peer)
}

impl Stalled {
    fn new() -> Self {
        let rig = established();
        let (script, send, peer) = stalled(&rig);
        Self {
            rig,
            script,
            send,
            peer,
        }
    }
}

/// The transport can go on with the header.
fn wake(script: &RefCell<Script>, then: Then) {
    let waker = {
        let mut script = script.borrow_mut();
        script.then = then;
        script.waiting.take().expect("the header is waiting")
    };
    waker.wake();
}

/// The transport goes on with the header.
fn go_on(script: &RefCell<Script>, driver: &Shared, then: Then) {
    wake(script, then);
    assert!(poll(Pin::new(&mut *driver.borrow_mut())).is_pending());
}

#[test]
fn a_header_that_the_transport_refuses_for_good_resets_the_stream() {
    #[derive(Clone, Copy, Debug)]
    enum Asked {
        Nothing,
        Finish,
        Reset,
    }
    for then in [Then::TakesNothing, Then::Fails] {
        for asked in [Asked::Nothing, Asked::Finish, Asked::Reset] {
            let mut stalled = Stalled::new();
            match asked {
                Asked::Nothing => {}
                Asked::Finish => stalled.send.finish().unwrap(),
                Asked::Reset => stalled
                    .send
                    .reset_at(StreamErrorCode::new(3), VarInt::ZERO)
                    .unwrap(),
            }
            go_on(&stalled.script, &stalled.rig.driver, then);
            let peer = &stalled.peer;
            assert_eq!(
                peer.reset_code(),
                Some(ErrorCode::H3_INTERNAL_ERROR),
                "{then:?} {asked:?}"
            );
            assert!(!peer.finished());
            // The stream takes no application data in place of the header.
            stalled.script.borrow_mut().then = Then::Writes;
            assert!(matches!(
                poll(pin!(stalled.send.write_all_unpin(b"data".as_slice(), ()))),
                Poll::Ready(Err(_))
            ));
            assert!(peer.read_available().is_empty());
            // Nor is a reset asked for that keeps the header.
            drop(stalled.send);
            assert_eq!(stalled.script.borrow().resets, []);
            assert_eq!(peer.sending_handles(), 0);
            assert_eq!(stalled.rig.peer.closed(), None);
        }
    }
}

#[test]
fn a_header_that_the_transport_refuses_at_once_is_never_kept_in_a_reset() {
    #[derive(Clone, Copy, Debug)]
    enum Ends {
        /// The session, inside the write of the header.
        Meanwhile,
        /// The session, later.
        Session,
        LetGo,
    }
    for then in [Then::TakesNothing, Then::Fails] {
        for ends in [Ends::Meanwhile, Ends::Session, Ends::LetGo] {
            let rig = established();
            let streams = rig.session.session.clone();
            let running = rig.session;
            let mut running = Some(running.driver);
            let script = Rc::new(RefCell::new(Script {
                then,
                ..Script::default()
            }));
            rig.window.borrow_mut().opened.script = Some(script.clone());
            if let Ends::Meanwhile = ends {
                let running = running.take();
                script.borrow_mut().during = Some(Box::new(move || drop(running)));
            }
            let opened = complete(&rig.driver, streams.open_unidirectional());
            let peer = rig.peer.accept_unidirectional().unwrap();
            assert_eq!(peer.reset_code(), Some(ErrorCode::H3_INTERNAL_ERROR));
            match ends {
                Ends::Meanwhile => assert!(opened.is_err()),
                Ends::Session => {
                    let send = opened.unwrap();
                    drop(running);
                    drop(send);
                }
                Ends::LetGo => drop(opened.unwrap()),
            }
            assert_eq!(script.borrow().resets, [], "{then:?} {ends:?}");
            assert_eq!(peer.sending_handles(), 0);
        }
    }
}

thread_local! {
    static WOKEN: RefCell<Option<Box<dyn FnOnce()>>> = const { RefCell::new(None) };
}

/// Does once what [`WOKEN`] has, when it is woken.
struct Does;

impl std::task::Wake for Does {
    fn wake(self: std::sync::Arc<Self>) {
        if let Some(what) = WOKEN.take() {
            what();
        }
    }
}

#[test]
fn what_follows_a_header_that_was_refused_does_not_go_before_the_end_of_the_stream() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Uses {
        Writes,
        Finishes,
        Resets,
        Commits,
    }
    for then in [Uses::Writes, Uses::Finishes, Uses::Resets, Uses::Commits] {
        let rig = established();
        let (first_script, mut first, mut first_peer) = stalled(&rig);
        let (script, mut send, peer) = stalled(&rig);
        first
            .reset_at(StreamErrorCode::new(1), VarInt::ZERO)
            .unwrap();
        if then == Uses::Commits {
            send.finish().unwrap();
        }
        // The end of the first stream wakes a task that uses the second.
        let result = Rc::new(RefCell::new(None));
        let mut what = {
            let (result, peer) = (result.clone(), peer.clone());
            move || {
                assert_eq!(peer.reset_code(), None);
                *result.borrow_mut() = Some(match then {
                    Uses::Writes => {
                        let write = poll(pin!(send.write_all_unpin(&b"late"[..], ())));
                        matches!(write, Poll::Ready(Err(_)))
                    }
                    Uses::Finishes => send.finish().is_err(),
                    Uses::Resets => send
                        .reset_at(StreamErrorCode::new(9), VarInt::ZERO)
                        .is_err(),
                    Uses::Commits => {
                        let committed = poll(pin!(send.all_data_committed()));
                        matches!(committed, Poll::Ready(Err(_)))
                    }
                });
                assert_eq!(peer.reset_code(), Some(ErrorCode::H3_INTERNAL_ERROR));
            }
        };
        let waker = Waker::from(std::sync::Arc::new(Does));
        let mut driver = pin!(SharedConnectionDriver::new(rig.driver.clone()));
        // The header of the first is whole before that of the second is refused.
        wake(&script, Then::TakesNothing);
        wake(&first_script, Then::Writes);
        // The rest of the header wakes the reader of the first as well, while the
        // driver has the connection. It reads on.
        let again = waker.clone();
        let mut read = Box::pin(async move {
            use nitori_io::ReadChunkHostExt as _;
            while let Ok(Some(_)) = first_peer
                .read_chunk_unpin(std::num::NonZeroUsize::MIN)
                .await
            {}
        });
        assert!(
            read.as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        WOKEN.set(Some(Box::new(move || {
            assert!(
                read.as_mut()
                    .poll(&mut Context::from_waker(&again))
                    .is_pending()
            );
            // Dropping this reader would withdraw its reset wake.
            WOKEN.set(Some(Box::new(move || {
                drop(read);
                what();
            })));
        })));
        assert!(poll(driver.as_mut()).is_pending());
        assert_eq!(result.take(), Some(true), "{then:?}");
    }
}

#[test]
fn the_last_handle_of_a_finished_stream_is_dropped_outside_the_connection() {
    let rig = established();
    let outside = Rc::new(RefCell::new(None));
    let script = {
        let (outside, shared) = (outside.clone(), rig.driver.clone());
        Script {
            then: Then::Writes,
            _let_go: OnDrop(Some(Box::new(move || {
                *outside.borrow_mut() = Some(shared.try_borrow_mut().is_ok());
            }))),
            ..Script::default()
        }
    };
    rig.window.borrow_mut().opened.script = Some(Rc::new(RefCell::new(script)));
    let mut send = complete(
        &rig.driver,
        rig.session.session.clone().open_unidirectional(),
    )
    .unwrap();
    rig.window.borrow_mut().opened.script = None;
    let peer = rig.peer.accept_unidirectional().unwrap();
    send.finish().unwrap();
    drop(send);
    let mut driver = pin!(SharedConnectionDriver::new(rig.driver.clone()));
    assert!(poll(driver.as_mut()).is_pending());
    // The connection waits for the peer to have all of it.
    assert_eq!(*outside.borrow(), None);
    assert!(peer.acknowledge_fin());
    assert!(poll(driver.as_mut()).is_pending());
    assert_eq!(*outside.borrow(), Some(true));
}

#[test]
fn the_options_of_a_header_are_dropped_outside_the_connection() {
    #[derive(Clone, Copy, Debug)]
    enum Ends {
        Written,
        Refused,
        /// The connection, inside the first write of the header.
        Connection,
    }
    for ends in [Ends::Written, Ends::Refused, Ends::Connection] {
        let rig = established();
        let streams = rig.session.session.clone();
        let mut driver = Some(Box::pin(SharedConnectionDriver::new(rig.driver.clone())));
        let script = Rc::new(RefCell::new(Script::default()));
        rig.window.borrow_mut().opened.script = Some(script.clone());
        if let Ends::Connection = ends {
            let driver = driver.take();
            script.borrow_mut().during = Some(Box::new(move || drop(driver)));
        }
        let dropped = Rc::new(RefCell::new(false));
        let options = {
            let (dropped, shared) = (dropped.clone(), rig.driver.clone());
            OnDrop(Some(Box::new(move || {
                *dropped.borrow_mut() = shared.try_borrow_mut().is_ok();
            })))
        };
        let opened = poll(pin!(streams.open_unidirectional_with(options)));
        let Poll::Ready(opened) = opened else {
            panic!("only stream credit delays an open")
        };
        match ends {
            Ends::Written => wake(&script, Then::Writes),
            Ends::Refused => wake(&script, Then::TakesNothing),
            Ends::Connection => assert!(opened.is_err()),
        }
        if let Some(driver) = &mut driver {
            assert!(!*dropped.borrow());
            assert!(poll(driver.as_mut()).is_pending());
        }
        assert!(*dropped.borrow(), "{ends:?}");
    }
}

#[test]
fn the_end_of_the_session_asks_for_no_reset_before_the_header() {
    for during_an_empty_write in [false, true] {
        let Stalled {
            rig,
            script,
            mut send,
            peer,
        } = Stalled::new();
        let running = rig.session;
        if during_an_empty_write {
            script.borrow_mut().during = Some(Box::new(move || drop(running.driver)));
            let view = Pin::new(&mut send).view();
            let written = <Send<Shared> as Write<()>>::poll_write(
                pin!(view),
                &mut Context::from_waker(Waker::noop()),
                &mut b"".as_slice(),
                &(),
            );
            assert!(matches!(written, Poll::Ready(Ok(None))));
            assert!(script.borrow().during.is_none());
        } else {
            drop(running.driver);
        }
        assert_eq!(script.borrow().resets, []);
        go_on(&script, &rig.driver, Then::Writes);
        let header = VarInt::from_u32(3);
        assert_eq!(script.borrow().resets, [header]);
        assert_eq!(peer.read_available(), [0x40, 0x54, 0]);
        assert_eq!(peer.reset_code(), Some(WT_SESSION_GONE));
        assert_eq!(peer.reliable_size(), Some(header));
    }
}
