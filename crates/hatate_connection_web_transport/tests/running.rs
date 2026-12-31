//! The application and the session driver take turns on a real CONNECT
//! stream over the in-memory layer. No timer or task scheduler is needed.
#[path = "running/collect.rs"]
mod collect;
mod common;
#[path = "running/wake.rs"]
mod wake;

use common::Signal;
use common::{
    EstablishedPair, capsule, close_capsule, complete, connect, default_pair, drain_capsule, poll,
    request_streams, response,
};
use hatate_connection::{BuildHeaders, Data, PseudoHeaders};
use hatate_connection_extended_connect::RequestPseudoHeaders;
use hatate_connection_web_transport::{
    NextEventError, Session, SessionEnd, SessionEvent, TerminatedSessionError,
};
use hatate_wire::error_code::ErrorCode;
use iku_semantics::{
    field::{FieldLine, WithIndexing},
    status::StatusCode,
};
use iku_uri::Authority;
use nitori_call::DirectAccess;
use nitori_codec::EncodeInto as _;
use nitori_io::prelude::*;
use std::{
    num::NonZeroUsize,
    pin::{Pin, pin},
    sync::Arc,
    task::Poll,
};

#[test]
fn an_informational_response_returns_both_sessions_to_continue() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let streams = request_streams(&client, &server, connect("/start"));
    let local = Session::declare(streams.client).unwrap();
    let remote = Session::declare(streams.server).unwrap();
    let id = local.id();
    let remote = crate::common::informational(
        complete(&ends, remote.write_response(response(103))).unwrap(),
    );
    let local = crate::common::informational(common::read_response(&client, &server, local, 103));
    assert_eq!(local.id(), id);
    let mut remote =
        crate::common::running(complete(&ends, remote.write_response(response(200))).unwrap());
    let local = crate::common::running(common::read_response(&client, &server, local, 200));
    let mut running = local;
    running.writer.finish().unwrap();
    remote.writer.finish().unwrap();
    assert_eq!(
        poll(pin!(running.driver)),
        Poll::Ready(SessionEnd::LocallyClosed)
    );
}

#[test]
fn cancelled_wait_preserves_the_capsule_and_drop_releases_it() {
    for value in [&b""[..], &b"abc"[..]] {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        let mut streams = request_streams(&client, &server, connect("/wait"));
        let session = Session::declare(streams.server).unwrap();
        let session =
            crate::common::running(complete(&ends, session.write_response(response(200))).unwrap());
        let mut running = session;
        let mut driver = pin!(running.driver);
        let signal = Arc::new(Signal::default());
        {
            let mut wait = pin!(running.reader.next_event());
            assert!(signal.poll(wait.as_mut()).is_pending());
            let data = capsule(5, value);
            complete(
                &ends,
                Data(DirectAccess(&data[..]))
                    .encode_into(streams.client.send.part_mut::<hatate_connection::Http>()),
            )
            .unwrap();
            assert!(poll(driver.as_mut()).is_pending());
            assert!(signal.take());
        }
        let Poll::Ready(Ok(SessionEvent::UninterpretedCapsuleReceived(mut loan))) =
            poll(pin!(running.reader.next_event()))
        else {
            panic!("the unclaimed capsule must stay in place")
        };
        assert_eq!(loan.header.length().get(), value.len() as u64);
        let mut received = Vec::new();
        complete(
            &ends,
            Pin::new(&mut loan.payload).read_to_end(&mut received),
        )
        .unwrap();
        assert_eq!(received, value);
        drop(loan);
        assert!(poll(driver.as_mut()).is_pending());
        running.writer.abort(ErrorCode::H3_MESSAGE_ERROR).unwrap();
    }
}

#[test]
fn a_reader_keeps_one_value_while_the_writer_sends_a_drain_and_the_driver_handles_frame_headers() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let mut streams = request_streams(&client, &server, connect("/split"));
    let session = Session::declare(streams.server).unwrap();
    let session =
        crate::common::running(complete(&ends, session.write_response(response(200))).unwrap());
    let mut running = session;
    let mut driver = pin!(running.driver);
    let resident = Arc::new(Signal::default());
    let application = Arc::new(Signal::default());
    let data = capsule(5, b"abc");
    complete(
        &ends,
        Data(DirectAccess(&data[..data.len() - 2]))
            .encode_into(streams.client.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    assert!(resident.poll(driver.as_mut()).is_pending());
    let Poll::Ready(Ok(SessionEvent::UninterpretedCapsuleReceived(mut loan))) =
        poll(pin!(running.reader.next_event()))
    else {
        panic!("expected the offered value")
    };
    let a = complete(&ends, loan.payload.read_chunk_unpin(NonZeroUsize::MIN))
        .unwrap()
        .unwrap();
    assert_eq!(common::bytes(a.chunk), b"a");
    complete(&ends, running.writer.request_drain()).unwrap();
    let _ = resident.take();
    {
        let mut next = pin!(loan.payload.read_chunk_unpin(NonZeroUsize::MIN));
        assert!(application.poll(next.as_mut()).is_pending());
        assert!(resident.take());
        assert!(resident.poll(driver.as_mut()).is_pending());
        complete(
            &ends,
            Data(*b"bc").encode_into(streams.client.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        assert!(resident.take());
        assert!(resident.poll(driver.as_mut()).is_pending());
        assert!(application.take());
        let Poll::Ready(Ok(Some(b))) = application.poll(next.as_mut()) else {
            panic!("expected the next payload")
        };
        assert_eq!(common::bytes(b.chunk), b"b");
    }
    let rest = [drain_capsule(), close_capsule(9, b"done")].concat();
    complete(
        &ends,
        Data(DirectAccess(&rest[..]))
            .encode_into(streams.client.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    streams
        .client
        .send
        .take::<hatate_connection::Http>()
        .value
        .finish()
        .unwrap();
    drop(loan);
    assert!(resident.take());
    assert!(resident.poll(driver.as_mut()).is_pending());
    assert!(matches!(
        poll(pin!(running.reader.next_event())),
        Poll::Ready(Ok(SessionEvent::DrainRequested(_)))
    ));
    assert!(resident.take());
    assert_eq!(
        resident.poll(driver.as_mut()),
        Poll::Ready(SessionEnd::PeerClosed)
    );
    let Poll::Ready(Ok(SessionEvent::Closed(close))) = poll(pin!(running.reader.next_event()))
    else {
        panic!("close must outlive the driver")
    };
    assert_eq!(close.application_error_code(), 9);
    assert_eq!(close.application_error_message(), "done");
    assert!(matches!(
        poll(pin!(running.reader.next_event())),
        Poll::Ready(Err(NextEventError::Inactive {
            source: TerminatedSessionError {
                end: SessionEnd::PeerClosed
            }
        }))
    ));
}

#[test]
fn dropping_the_resident_wakes_the_reader_and_reports_the_cause() {
    let pair = EstablishedPair::new();
    let mut running = pair.client_session;
    let signal = Arc::new(Signal::default());
    let mut wait = pin!(running.reader.next_event());
    assert!(signal.poll(wait.as_mut()).is_pending());
    drop(running.driver);
    assert!(signal.take());
    assert!(matches!(
        signal.poll(wait.as_mut()),
        Poll::Ready(Err(NextEventError::Inactive {
            source: TerminatedSessionError {
                end: SessionEnd::DriverDropped
            }
        }))
    ));
    assert_eq!(
        running.writer.abort(ErrorCode::H3_MESSAGE_ERROR),
        Err(TerminatedSessionError {
            end: SessionEnd::DriverDropped
        })
    );
}

struct StatusOnly(StatusCode);
impl BuildHeaders for StatusOnly {
    type Request = RequestPseudoHeaders;
    type Output = StatusCode;
    type Error = &'static str;
    fn begin(pseudo: Self::Start) -> Result<Self, Self::Error> {
        let PseudoHeaders::Response(code) = pseudo else {
            return Err("wrong kind");
        };
        Ok(Self(code.value))
    }
    fn push(&mut self, _: FieldLine) -> Result<(), Self::Error> {
        Ok(())
    }
    fn finish(self, _: Option<WithIndexing<Authority>>) -> Result<Self::Output, Self::Error> {
        if self.0.get() == 200 {
            Err("local failure")
        } else {
            Ok(self.0)
        }
    }
}

#[test]
fn only_a_completed_response_is_delivered_and_the_wire_status_is_not_rolled_back() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let streams = request_streams(&client, &server, connect("/builder"));
    let local = Session::declare(streams.client).unwrap();
    let remote = Session::declare(streams.server).unwrap();
    let remote = crate::common::informational(
        complete(&ends, remote.write_response(response(103))).unwrap(),
    );
    let status = complete(&ends, local.read_response::<StatusOnly>()).unwrap();
    assert_eq!(status.headers.unwrap().get(), 103);
    let local = common::informational(status.handshake);
    let _remote =
        crate::common::running(complete(&ends, remote.write_response(response(200))).unwrap());
    let response = complete(&ends, local.read_response::<StatusOnly>()).unwrap();
    assert_eq!(response.headers, Err("local failure"));
    common::running(response.handshake)
        .writer
        .abort(ErrorCode::H3_REQUEST_CANCELLED)
        .unwrap();
}

#[test]
fn reader_claim_order_and_skipping_preserve_driver_progress() {
    use hatate_connection_web_transport::{
        Handshake, SessionClaimError, SessionDriver, SessionReader, SessionWriter,
    };
    use std::{cell::RefCell, rc::Rc};
    for attach in [false, true] {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        let mut streams = request_streams(&client, &server, connect("/skip"));
        let session = Session::declare(streams.server).unwrap();
        let Handshake::Established(core) =
            complete(&ends, session.write_response(response(200))).unwrap()
        else {
            panic!("expected establishment")
        };
        let state = Rc::new(RefCell::new(core));
        assert!(matches!(
            SessionWriter::new(state.clone()),
            Err(SessionClaimError::DriverUnclaimed)
        ));
        let reader = attach.then(|| SessionReader::new(state.clone()).unwrap());
        let mut driver = SessionDriver::new(state.clone()).unwrap();
        assert!(matches!(
            SessionReader::new(state.clone()),
            Err(SessionClaimError::ReaderUnavailable)
        ));
        assert!(matches!(
            SessionDriver::new(state.clone()),
            Err(SessionClaimError::DriverClaimed)
        ));
        let _writer = SessionWriter::new(state).unwrap();
        let data = [capsule(5, b"first"), drain_capsule(), capsule(5, b"second")].concat();
        complete(
            &ends,
            Data(DirectAccess(&data[..]))
                .encode_into(streams.client.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        assert!(poll(pin!(&mut driver)).is_pending());
        drop(reader);
        streams
            .client
            .send
            .take::<hatate_connection::Http>()
            .value
            .finish()
            .unwrap();
        assert_eq!(complete(&ends, driver), SessionEnd::PeerClosed);
    }
}

#[test]
fn shared_streams_recover_exclusivity_after_the_last_clone() {
    use nitori_sync::{IntoShared, IsExclusive, LocalShare};
    let pair = EstablishedPair::new();
    let stream = complete(
        &[&pair.client],
        pair.client_session.session.open_bidirectional(),
    )
    .unwrap();
    assert!(stream.receive.is_exclusive() && stream.send.is_exclusive());
    let mut reader = IntoShared::<LocalShare>::into_shared(stream.receive);
    let mut writer = IntoShared::<LocalShare>::into_shared(stream.send);
    let others = (reader.clone(), writer.clone());
    assert!(!reader.is_exclusive() && !writer.is_exclusive());
    assert!(reader.get_mut().is_none() && writer.get_mut().is_none());
    drop(others);
    assert!(reader.is_exclusive() && writer.is_exclusive());
    assert!(reader.get_mut().is_some() && writer.get_mut().is_some());
}
