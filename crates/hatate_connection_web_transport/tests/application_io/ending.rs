//! The session ends while a read has borrowed its handle of the stream.
use super::{DURING_READ, Marks, Rig, complete, poll};
use hatate_connection_web_transport::StreamError;
use hatate_wire::error_code::ErrorCode;
use hatate_wire_web_transport::WT_SESSION_GONE;
use nitori_io::PollReadExt as _;
use std::{
    cell::Cell,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, Waker},
};

#[test]
fn a_session_ending_in_a_read_gives_up_the_reading() {
    for arrived in [true, false] {
        let rig = Rig::new();
        let source = rig.peer.open_unidirectional();
        source.write(&[0x40, 0x54, 0]);
        if arrived {
            source.write(b"ab");
        }
        let mut stream = complete(&rig.driver, rig.streams.accept_unidirectional()).unwrap();
        assert_eq!(source.stopped(), None);

        let ended = Rc::new(Cell::new(false));
        let mut running = rig.running;
        DURING_READ.set(Some(Box::new({
            let (ended, source) = (Rc::clone(&ended), source.clone());
            move || {
                running
                    .writer
                    .abort(ErrorCode::H3_REQUEST_CANCELLED)
                    .unwrap();
                // The read has the handle: the session cannot use it now.
                assert_eq!(source.stopped(), None);
                ended.set(true);
            }
        })));
        let mut out = Vec::new();
        let read =
            Pin::new(&mut stream).poll_read(&mut Context::from_waker(Waker::noop()), &mut out);
        assert!(ended.get());
        if arrived {
            // The bytes that the read took belong to the application.
            let Poll::Ready(Ok(Some(segment))) = read else {
                panic!("the byte was lost")
            };
            assert_eq!(segment.metadata, Marks(b"a".to_vec()));
            assert_eq!(out, b"a");
        } else {
            assert!(matches!(read, Poll::Ready(Err(StreamError::Ended { .. }))));
        }
        assert_eq!(source.stopped(), Some(WT_SESSION_GONE));
        assert_eq!(source.abandoned(), Some(WT_SESSION_GONE));
        let next =
            Pin::new(&mut stream).poll_read(&mut Context::from_waker(Waker::noop()), &mut out);
        assert!(matches!(next, Poll::Ready(Err(StreamError::Ended { .. }))));
        let _ = poll(Pin::new(&mut *rig.driver.driver()));
    }
}
