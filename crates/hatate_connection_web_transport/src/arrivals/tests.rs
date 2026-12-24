use core::task::Waker;

use hatate_connection::test_support::{MemoryLayer, memory_layers};
use hatate_wire_web_transport::{SessionId, StreamHeader, StreamStart};
use nitori_sync::SyncShare;

use super::*;
use crate::EarlyStreams;

const STREAMS: usize = 100;
const SESSION: StreamId = StreamId::new(VarInt::ZERO);

/// A session with streams that wait for the application.
fn session() -> SessionStreams<MemoryLayer, SyncShare> {
    let (peer, own) = memory_layers();
    let mut streams = SessionStreams::new(EarlyStreams::default(), Default::default);
    streams.establish();
    for _ in 0..STREAMS {
        let _ = peer.open_unidirectional();
        let id = SessionId::try_from(VarInt::ZERO).unwrap();
        let stream = Arrived::Uni(StreamParts {
            header: StreamHeader::new(StreamStart::Unidirectional, id),
            io: own.accept_unidirectional().unwrap(),
        });
        streams.incoming(stream, SessionState::Established, true, false);
    }
    assert_eq!(streams.uni.queue.len(), STREAMS);
    streams
}

#[test]
fn a_queue_keeps_little_room_once_its_streams_are_taken() {
    let mut streams = session();
    let mut ticket = Ticket::default();
    for _ in 0..STREAMS {
        let mut key = Registration::new(&mut ticket);
        let taken = streams.uni.accept(true, &mut key, Waker::noop());
        assert!(taken.is_ready());
    }
    assert!(streams.uni.queue.capacity() <= 2 * KEPT_ROOM);
}

#[test]
fn a_session_that_ended_keeps_no_room_for_streams_that_nobody_took() {
    let mut streams = session();
    streams.end(SESSION, true);
    assert_eq!(streams.uni.queue.capacity(), 0);
}
