//! The role of this endpoint on a request stream.

use hatate_wire::Role;

/// The endpoint that opens a request stream: it writes the request and
/// reads the response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Client;

/// The endpoint that accepts a request stream: it reads the request and
/// writes the response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Server;

/// The local role of both ends of one HTTP/3 request stream.
///
/// Only [`Client`] and [`Server`] implement this trait. The role is known
/// once [`open_request`](crate::ConnectionHandle::open_request) or
/// [`accept_request`](crate::ConnectionHandle::accept_request) succeeds.
/// The two ends can still be operated independently.
pub trait RequestStreamRole: Sealed + Copy + Send + Sync + Unpin + 'static {}

impl RequestStreamRole for Client {}
impl RequestStreamRole for Server {}

// The module is private.
pub trait Sealed {
    const ROLE: Role;
}

impl Sealed for Client {
    const ROLE: Role = Role::Client;
}

impl Sealed for Server {
    const ROLE: Role = Role::Server;
}
