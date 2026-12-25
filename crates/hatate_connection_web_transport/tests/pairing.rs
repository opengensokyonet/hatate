//! A declaration must leave mismatched ends available to their original requests.
mod common;

use common::{
    Request, Wt, complete, connect, default_pair, read_response, request_streams, response, settle,
    write_response,
};
use hatate_connection::HeadersFrame;
use hatate_connection_web_transport::{DeclareSessionError, Session, SessionState};
use hatate_wire::error_code::ErrorCode;
use nitori_codec::EncodeInto as _;
use std::mem::swap;

fn mismatched<R: hatate_connection::RequestStreamRole>(
    mut request: Request<Wt, R>,
) -> Request<Wt, R> {
    assert!(!request.send.http().is_paired_with(request.receive.http()));
    let Err(DeclareSessionError::MismatchedRequest { request }) = Session::declare(request) else {
        panic!("expected a mismatched request")
    };
    request
}

// Both declarations must return the supplied ends, ready to pair again.
fn cross_and_restore<R: hatate_connection::RequestStreamRole>(
    mut a: Request<Wt, R>,
    mut b: Request<Wt, R>,
) -> (Request<Wt, R>, Request<Wt, R>) {
    swap(&mut a.receive, &mut b.receive);
    a = mismatched(a);
    b = mismatched(b);
    swap(&mut a.receive, &mut b.receive);
    assert!(a.send.http().is_paired_with(a.receive.http()));
    assert!(b.send.http().is_paired_with(b.receive.http()));
    (a, b)
}

#[test]
fn equal_ids_and_methods_on_distinct_connections_do_not_pair() {
    let (client, server) = default_pair();
    let (other_client, other_server) = default_pair();
    let mut a = request_streams(&client, &server, connect("/first"));
    let mut b = request_streams(&other_client, &other_server, connect("/second"));
    assert_eq!(a.client.send.http().id(), b.client.receive.http().id());
    let (left, right) = cross_and_restore(a.client, b.client);
    let (first, second) = cross_and_restore(a.server, b.server);
    let mut left = Session::declare(left).unwrap();
    let mut right = Session::declare(right).unwrap();
    let mut first = Session::declare(first).unwrap();
    let mut second = Session::declare(second).unwrap();
    write_response(&[&client, &server], &mut first, response(200));
    write_response(&[&other_client, &other_server], &mut second, response(403));
    assert_eq!(read_response(&client, &server, &mut left), 200);
    assert_eq!(read_response(&other_client, &other_server, &mut right), 403);
    assert_eq!(left.state(), SessionState::Established);
    assert_eq!(right.state(), SessionState::Rejected);
}

#[test]
fn opposite_endpoints_have_the_same_id_but_different_roles() {
    let (client, server) = default_pair();
    let mut stream = request_streams(&client, &server, connect("/session"));
    assert_eq!(
        stream.client.send.http().id(),
        stream.server.receive.http().id()
    );
    let _client: Session<_, hatate_connection::Client> = Session::declare(stream.client).unwrap();
    let _server: Session<_, hatate_connection::Server> = Session::declare(stream.server).unwrap();
}

#[test]
fn a_mismatch_cannot_reset_other_requests_or_displace_the_declared_session() {
    let (client, server) = default_pair();
    let active = request_streams(&client, &server, connect("/active"));
    let mut local = Session::declare(active.client).unwrap();
    let mut remote = Session::declare(active.server).unwrap();
    let mut a = request_streams(&client, &server, connect("/a"));
    let mut b = request_streams(&client, &server, connect("/b"));
    assert_ne!(a.server.send.http().id(), b.server.receive.http().id());
    let (mut a, mut b) = cross_and_restore(a.server, b.server);
    let ends = [&client, &server];
    complete(&ends, HeadersFrame(response(404)).encode_into(&mut a.send)).unwrap();
    complete(&ends, HeadersFrame(response(404)).encode_into(&mut b.send)).unwrap();
    write_response(&ends, &mut remote, response(200));
    assert_eq!(read_response(&client, &server, &mut local), 200);
    assert_eq!(remote.state(), SessionState::Established);
}

#[test]
fn mismatched_ends_take_precedence_over_connection_end() {
    let (client, server) = default_pair();
    let a = request_streams(&client, &server, connect("/a"));
    let b = request_streams(&client, &server, connect("/b"));
    client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&client, &server);
    let (first, second) = cross_and_restore(a.client, b.client);
    for request in [first, second] {
        assert!(matches!(
            Session::declare(request),
            Err(DeclareSessionError::ConnectionEnded { .. })
        ));
    }
}
