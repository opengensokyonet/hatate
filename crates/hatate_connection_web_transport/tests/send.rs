//! A mutex-backed session and its application operations can move between tasks.
#![recursion_limit = "256"]

mod common;

use common::{
    CLIENT_CONTROL, Locals, Wt, bytes, capsule, data_after_head, data_frame, drain_capsule, poll,
    response, wire_connect,
};
use hatate_connection::{
    ConnectionConfig, ConnectionCore, ConnectionDriver, ConnectionHandle, RequestStreamFrame,
    test_support::memory_layers,
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{Session, SessionEnd, SessionEvent};
use hatate_wire::Role;
use iku_capsule::{Capsule, CapsuleHeader, CapsuleType};
use nitori_io::ReadChunkHostExt as _;

use sakuya_var_int::VarInt;
use std::{
    num::NonZeroUsize,
    pin::{Pin, pin},
    sync::{Arc, Mutex},
    task::Poll,
};

type Shared = Arc<Mutex<ConnectionCore<Wt>>>;

fn assert_send<T: Send>(_: &T) {}

fn complete<F: Future>(connection: &mut ConnectionDriver<Shared>, future: F) -> F::Output {
    let mut task = pin!(future);
    for _ in 0..50 {
        if let Poll::Ready(output) = poll(task.as_mut()) {
            return output;
        }
        assert!(poll(Pin::new(&mut *connection)).is_pending());
    }
    panic!("the in-memory operation did not complete")
}

#[test]
fn the_driver_reader_writer_and_their_capsule_operations_are_send() {
    let (peer, layer) = memory_layers();
    let shared = Arc::new(Mutex::new(
        ConnectionCore::<Wt>::with_settings(
            layer,
            Role::Server,
            ConnectionConfig::default(),
            Locals::default().list(),
        )
        .unwrap(),
    ));
    let mut connection = ConnectionDriver::new(shared.clone()).unwrap();
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    assert!(poll(Pin::new(&mut connection)).is_pending());
    let control = peer.open_unidirectional();
    control.write(&CLIENT_CONTROL);
    let stream = peer.open_bidirectional();
    stream.send.write(&wire_connect());
    let mut request = complete(&mut connection, handle.accept_request()).unwrap();
    assert!(matches!(
        complete(
            &mut connection,
            request
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    complete(&mut connection, handle.peer_settings(|_| ())).unwrap();
    let session = Session::declare(request).unwrap();
    let session = crate::common::running_with(
        complete(&mut connection, session.write_response(response(200))).unwrap(),
        |core| Arc::new(Mutex::new(core)),
    );
    let mut running = session;
    assert_send(&running.driver);
    assert_send(&running.reader);
    assert_send(&running.writer);
    check_sync_streams(complete(&mut connection, running.session.open_bidirectional()).unwrap());

    let mut wait = pin!(running.reader.next_event());
    assert!(poll(Pin::new(&mut running.driver)).is_pending());
    assert!(poll(wait.as_mut()).is_pending());
    assert_send(&wait);
    stream.send.write(&data_frame(&capsule(5, b"x")));
    assert!(poll(Pin::new(&mut running.driver)).is_pending());
    let Poll::Ready(Ok(SessionEvent::UninterpretedCapsuleReceived(mut received))) =
        poll(wait.as_mut())
    else {
        panic!("expected the peer's capsule")
    };
    assert_send(&received.payload);
    let read = received.payload.read_chunk_unpin(NonZeroUsize::MIN);
    assert_send(&read);
    let chunk = complete(&mut connection, read).unwrap().unwrap();
    assert_eq!(bytes(chunk.chunk), b"x");
    drop(received);

    let drain = running.writer.request_drain();
    assert_send(&drain);
    complete(&mut connection, drain).unwrap();
    let send = running.writer.write_capsule(Capsule {
        header: CapsuleHeader::new(CapsuleType::new(VarInt::from_u32(5)), VarInt::from_u32(1)),
        payload: VarInt::from_u32(42),
    });
    assert_send(&send);
    complete(&mut connection, send).unwrap();
    assert_eq!(
        data_after_head(&stream.receive.read_available()),
        [(0, drain_capsule()), (0, capsule(5, &[42]))]
    );
    running.writer.finish().unwrap();
    // The driver waits for the peer now, and can still change threads.
    assert!(poll(Pin::new(&mut running.driver)).is_pending());
    stream.send.end();
    assert_eq!(
        poll(Pin::new(&mut running.driver)),
        Poll::Ready(SessionEnd::LocallyClosed)
    );
}

fn check_sync_streams(
    stream: hatate_connection::quic::BidirectionalStream<
        hatate_connection_web_transport::Receive<Shared>,
        hatate_connection_web_transport::Send<Shared>,
    >,
) {
    use nitori_sync::{IntoShared, IsExclusive, SyncShare};
    fn check<T: Send + Sync + Clone + IsExclusive + std::fmt::Debug>(end: T) {
        assert!(end.is_exclusive());
        let other = end.clone();
        assert!(!other.is_exclusive() && !end.is_exclusive());
        drop(other);
        assert!(end.is_exclusive());
    }
    check(IntoShared::<SyncShare>::into_shared(stream.receive));
    check(IntoShared::<SyncShare>::into_shared(stream.send));
}
