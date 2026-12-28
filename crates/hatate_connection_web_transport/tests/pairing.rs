//! A declaration must leave mismatched ends available to their original requests.
mod common;

use common::{
    Request, Wt, complete, connect, default_pair, read_response, request_streams, response, settle,
    write_response,
};
use hatate_connection::{HeadersFrame, Http, RequestStreamRole};
use hatate_connection_datagram::Part as DatagramPart;
use hatate_connection_web_transport::{DeclareSessionError, Session, SessionState};
use hatate_wire::error_code::ErrorCode;
use nitori_codec::EncodeInto as _;
use std::mem::swap;

fn mismatched<R: hatate_connection::RequestStreamRole>(request: Request<Wt, R>) -> Request<Wt, R> {
    assert!(
        !request
            .send
            .part::<hatate_connection::Http>()
            .is_paired_with(request.receive.part::<hatate_connection::Http>())
    );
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
    assert!(
        a.send
            .part::<hatate_connection::Http>()
            .is_paired_with(a.receive.part::<hatate_connection::Http>())
    );
    assert!(
        b.send
            .part::<hatate_connection::Http>()
            .is_paired_with(b.receive.part::<hatate_connection::Http>())
    );
    (a, b)
}

/// Exchanges only the components for the datagrams of one direction.
type Exchange<R> = fn(&mut Request<Wt, R>, &mut Request<Wt, R>);

fn datagram_exchanges<R: RequestStreamRole>() -> [Exchange<R>; 2] {
    [
        |a, b| {
            swap(
                a.receive.part_mut::<DatagramPart>(),
                b.receive.part_mut::<DatagramPart>(),
            );
        },
        |a, b| {
            swap(
                a.send.part_mut::<DatagramPart>(),
                b.send.part_mut::<DatagramPart>(),
            );
        },
    ]
}

/// Exchanges the datagrams of `a` and `b`, which are declared then, and gives
/// both back as they were.
fn cross_datagrams<R: RequestStreamRole>(
    mut a: Request<Wt, R>,
    mut b: Request<Wt, R>,
) -> [Request<Wt, R>; 2] {
    for exchange in datagram_exchanges() {
        exchange(&mut a, &mut b);
        let mut returned = [a, b].map(|request| {
            assert!(
                request
                    .send
                    .part::<Http>()
                    .is_paired_with(request.receive.part::<Http>())
            );
            let Err(DeclareSessionError::MismatchedRequest { request }) = Session::declare(request)
            else {
                panic!("expected a request with the datagrams of another one")
            };
            request
        });
        let [one, other] = &mut returned;
        exchange(one, other);
        [a, b] = returned;
    }
    [a, b]
}

#[test]
fn the_datagrams_of_another_request_do_not_pair() {
    // Of the same connection, and of another one, where the stream has the
    // same identifier.
    let (client, server) = default_pair();
    let (other_client, other_server) = default_pair();
    let ends = [&client, &server];
    let a = request_streams(&client, &server, connect("/a"));
    let b = request_streams(&client, &server, connect("/b"));
    let other = request_streams(&other_client, &other_server, connect("/a"));
    assert_ne!(a.server.send.id(), b.server.send.id());
    assert_eq!(a.server.send.id(), other.server.send.id());
    let [remote, _b] = cross_datagrams(a.server, b.server);
    let [remote, _other] = cross_datagrams(remote, other.server);
    let [local, _b] = cross_datagrams(a.client, b.client);
    let [local, _other] = cross_datagrams(local, other.client);

    // Nothing was taken of the requests.
    let mut local = Session::declare(local).unwrap();
    let mut remote = Session::declare(remote).unwrap();
    write_response(&ends, &mut remote, response(200));
    assert_eq!(read_response(&client, &server, &mut local), 200);
}

#[test]
fn the_datagrams_of_another_request_take_precedence_over_connection_end() {
    let (client, server) = default_pair();
    let a = request_streams(&client, &server, connect("/a"));
    let b = request_streams(&client, &server, connect("/b"));
    client.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle(&client, &server);
    for request in cross_datagrams(a.client, b.client) {
        assert!(matches!(
            Session::declare(request),
            Err(DeclareSessionError::ConnectionEnded { .. })
        ));
    }
}

#[test]
fn equal_ids_and_methods_on_distinct_connections_do_not_pair() {
    let (client, server) = default_pair();
    let (other_client, other_server) = default_pair();
    let a = request_streams(&client, &server, connect("/first"));
    let b = request_streams(&other_client, &other_server, connect("/second"));
    assert_eq!(a.client.send.id(), b.client.receive.id());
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
    let stream = request_streams(&client, &server, connect("/session"));
    assert_eq!(stream.client.send.id(), stream.server.receive.id());
    let _client: Session<_, hatate_connection::Client> = Session::declare(stream.client).unwrap();
    let _server: Session<_, hatate_connection::Server> = Session::declare(stream.server).unwrap();
}

#[test]
fn a_mismatch_cannot_reset_other_requests_or_displace_the_declared_session() {
    let (client, server) = default_pair();
    let active = request_streams(&client, &server, connect("/active"));
    let mut local = Session::declare(active.client).unwrap();
    let mut remote = Session::declare(active.server).unwrap();
    let a = request_streams(&client, &server, connect("/a"));
    let b = request_streams(&client, &server, connect("/b"));
    assert_ne!(a.server.send.id(), b.server.receive.id());
    let (mut a, mut b) = cross_and_restore(a.server, b.server);
    let ends = [&client, &server];
    complete(
        &ends,
        HeadersFrame(response(404)).encode_into(a.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
    complete(
        &ends,
        HeadersFrame(response(404)).encode_into(b.send.part_mut::<hatate_connection::Http>()),
    )
    .unwrap();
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
