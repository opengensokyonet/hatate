use hatate_connection::test_support::{MemoryLayer, memory_layers};
use hatate_wire_web_transport::{SessionId, StreamHeader, StreamParts, StreamStart};
use nitori_sync::SyncShare;
use sakuya_var_int::VarInt;

use super::{ActiveStreams, GivenUp, WT_SESSION_GONE};
use crate::arrivals::Arrived;

#[test]
fn a_session_keeps_no_room_for_the_streams_that_it_gave_up() {
    const STREAMS: usize = 100;
    let (peer, own) = memory_layers();
    let mut streams = ActiveStreams::<MemoryLayer, SyncShare>::new(Default::default);
    for before in [0, 1] {
        let mut later = GivenUp::default();
        for count in [before, STREAMS] {
            for _ in 0..count {
                let _ = peer.open_unidirectional();
                let session = SessionId::try_from(VarInt::ZERO).unwrap();
                let stream = Arrived::Uni(StreamParts {
                    header: StreamHeader::new(StreamStart::Unidirectional, session),
                    io: own.accept_unidirectional().unwrap(),
                });
                streams.reject(stream, WT_SESSION_GONE);
            }
            streams.give_up_to(&mut later);
            assert_eq!(streams.given_up.0.capacity(), 0);
        }
        assert_eq!(later.0.len(), before + STREAMS);
    }
}
