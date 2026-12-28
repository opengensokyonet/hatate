//! The application and the session driver take turns on a real CONNECT
//! stream over the in-memory layer. No timer or task scheduler is needed.
#[path = "running/collect.rs"]
mod collect;
mod common;
#[path = "running/wake.rs"]
mod wake;

use common::Signal;
use common::{
    EstablishedPair, Sync as Local, capsule, close_capsule, complete, connect, default_pair,
    drain_capsule, poll, request_streams, response,
};
use hatate_connection::{BuildHeaders, Data, PseudoHeaders};
use hatate_connection_extended_connect::RequestPseudoHeaders;
use hatate_connection_web_transport::{
    FinishCapsule as _, InactiveSessionError, NextEventError, ReadResponseError, Session,
    SessionEnd, SessionEvent, SessionState, TerminatedSessionError,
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
fn a_failed_start_returns_the_session_to_continue_the_handshake() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let streams = request_streams(&client, &server, connect("/start"));
    let mut local = Session::declare(streams.client).unwrap();
    let mut remote = Session::declare(streams.server).unwrap();
    let id = local.id();
    complete(&ends, remote.write_response(response(103))).unwrap();
    assert_eq!(common::read_response(&client, &server, &mut local), 103);
    let Err(error) = local.start::<Local>() else {
        panic!("a 103 response left the session declared")
    };
    assert_eq!(error.source, InactiveSessionError::NotEstablished);
    let mut local = error.session;
    assert_eq!(local.id(), id);
    assert_eq!(local.state(), SessionState::Declared);
    complete(&ends, remote.write_response(response(200))).unwrap();
    assert_eq!(common::read_response(&client, &server, &mut local), 200);
    let mut running = local.start::<Local>().unwrap();
    running.writer.finish().unwrap();
    pin!(remote).finish().unwrap();
    assert_eq!(
        poll(pin!(running.driver)),
        Poll::Ready(SessionEnd::LocallyClosed)
    );
}

#[test]
fn an_unclaimed_capsule_survives_a_cancelled_wait_but_abandoning_it_ends_the_session() {
    for value in [&b""[..], &b"abc"[..]] {
        let (client, server) = default_pair();
        let ends = [&client, &server];
        let mut streams = request_streams(&client, &server, connect("/wait"));
        let mut session = Session::declare(streams.server).unwrap();
        complete(&ends, session.write_response(response(200))).unwrap();
        let mut running = session.start::<Local>().unwrap();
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
        // Even a fully read or empty capsule has not been returned.
        drop(loan);
        assert_eq!(
            poll(driver.as_mut()),
            Poll::Ready(SessionEnd::ReadCancelled)
        );
        assert_eq!(
            running.writer.abort(ErrorCode::H3_MESSAGE_ERROR),
            Err(TerminatedSessionError {
                end: SessionEnd::ReadCancelled
            })
        );
    }
}

#[test]
fn a_reader_keeps_one_value_while_the_writer_sends_a_drain_and_the_driver_handles_frame_headers() {
    let (client, server) = default_pair();
    let ends = [&client, &server];
    let mut streams = request_streams(&client, &server, connect("/split"));
    let mut session = Session::declare(streams.server).unwrap();
    complete(&ends, session.write_response(response(200))).unwrap();
    let mut running = session.start::<Local>().unwrap();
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
    loan.finish();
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
            source: InactiveSessionError::Terminated {
                source: TerminatedSessionError {
                    end: SessionEnd::PeerClosed
                }
            }
        }))
    ));
}

#[test]
fn dropping_the_resident_wakes_the_reader_and_reports_the_cause() {
    let pair = EstablishedPair::new();
    let mut running = pair.client_session.start::<Local>().unwrap();
    let signal = Arc::new(Signal::default());
    let mut wait = pin!(running.reader.next_event());
    assert!(signal.poll(wait.as_mut()).is_pending());
    drop(running.driver);
    assert!(signal.take());
    assert!(matches!(
        signal.poll(wait.as_mut()),
        Poll::Ready(Err(NextEventError::Inactive {
            source: InactiveSessionError::Terminated {
                source: TerminatedSessionError {
                    end: SessionEnd::DriverDropped
                }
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
    let mut local = Session::declare(streams.client).unwrap();
    let mut remote = Session::declare(streams.server).unwrap();
    complete(&ends, remote.write_response(response(103))).unwrap();
    let status = complete(&ends, local.read_response::<StatusOnly>()).unwrap();
    assert_eq!(status.get(), 103);
    assert_eq!(local.state(), SessionState::Declared);
    complete(&ends, remote.write_response(response(200))).unwrap();
    assert!(matches!(
        complete(&ends, local.read_response::<StatusOnly>()),
        Err(ReadResponseError::Build {
            source: "local failure"
        })
    ));
    assert_eq!(local.state(), SessionState::Established);
    pin!(local).abort(ErrorCode::H3_REQUEST_CANCELLED).unwrap();
}
