use super::{
    EstablishedPair, Local, Session, SessionEnd, SessionEvent, Signal, capsule, complete, connect,
    default_pair, poll, request_streams, response,
};
use hatate_connection::Data;
use hatate_connection_web_transport::FinishCapsule as _;
use nitori_call::DirectAccess;
use nitori_codec::EncodeInto as _;
use nitori_io::prelude::*;
use std::{num::NonZeroUsize, pin::pin, sync::Arc, task::Poll};

#[test]
fn finishing_each_side_wakes_the_driver_waiting_for_peer_input() {
    let pair = EstablishedPair::new();
    let mut running = pair.server_session.start::<Local>().unwrap();
    let mut driver = pin!(running.driver);
    let resident = Arc::new(Signal::default());
    assert!(resident.poll(driver.as_mut()).is_pending());
    // Disregard any notification from installing the resident read.
    let _ = resident.take();
    running.writer.finish().unwrap();
    assert!(resident.take(), "finishing must wake the parked driver");
    assert!(resident.poll(driver.as_mut()).is_pending());
    let _ = resident.take();
    pin!(pair.client_session).finish().unwrap();
    assert!(resident.take(), "the peer's end must wake the driver");
    assert_eq!(
        resident.poll(driver.as_mut()),
        Poll::Ready(SessionEnd::LocallyClosed)
    );
}

#[test]
fn a_wait_for_the_next_frame_ends_with_its_capsule() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let mut streams = request_streams(&client, &server, connect("/frames"));
    let mut session = Session::declare(streams.server).unwrap();
    complete(&ends, session.write_response(response(200))).unwrap();
    let mut running = session.start::<Local>().unwrap();
    let mut driver = pin!(running.driver);
    let first = capsule(5, b"abc");
    let (first, rest) = first.split_at(first.len() - 2);
    complete(
        &ends,
        Data(DirectAccess(first))
            .encode_into(streams.client.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    assert!(poll(driver.as_mut()).is_pending());
    let Poll::Ready(Ok(SessionEvent::UninterpretedCapsuleReceived(mut value))) =
        poll(pin!(running.reader.next_event()))
    else {
        panic!("the first capsule arrived");
    };
    complete(&ends, value.payload.read_chunk_unpin(NonZeroUsize::MIN)).unwrap();
    // It asks the driver for the next frame.
    assert!(poll(pin!(value.payload.read_chunk_unpin(NonZeroUsize::MIN))).is_pending());
    value.finish();
    let rest = [rest, &capsule(6, b"")].concat();
    complete(
        &ends,
        Data(DirectAccess(&rest[..]))
            .encode_into(streams.client.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    assert!(poll(driver.as_mut()).is_pending());
    let Poll::Ready(Ok(SessionEvent::UninterpretedCapsuleReceived(value))) =
        poll(pin!(running.reader.next_event()))
    else {
        panic!("the second capsule arrived");
    };
    // Nothing asks for a frame of the second.
    assert!(poll(driver.as_mut()).is_pending());
    value.finish();
    assert!(poll(driver.as_mut()).is_pending());
}
