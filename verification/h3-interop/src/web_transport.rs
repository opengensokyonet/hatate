//! The WebTransport server and client of hatate on sakuya, for the test cases
//! of the runner's `webtransport.md`
//! ([draft-ietf-webtrans-http3-17](https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17)).
//!
//! A client makes one session, on one connection. Then one side asks for files,
//! all at once, and the other serves them from its `/www`; whoever asked closes
//! the session once it has them all. Which side asks, and over what, is the test
//! case ([`environment::TestCase`]).
//!
//! hatate has one session at a time on a connection, so the client refuses
//! `REQUESTS` with more than one endpoint, which `webtransport.md` allows and no
//! test case of the runner has.

pub mod client;
pub mod environment;
mod http;
mod names;
mod request;
pub mod server;
mod session;
mod transfer;
