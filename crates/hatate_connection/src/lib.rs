//! An HTTP/3 connection as a nitori driver.
#![feature(impl_trait_in_assoc_type)]
#![no_std]
#![forbid(unsafe_code)]
#![warn(
    missing_docs,
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::alloc_instead_of_core
)]

extern crate alloc;
#[cfg(any(test, feature = "test-support"))]
extern crate std;

mod clock;
mod codeless;
mod composition;
pub mod error;
mod peer;
mod qpack_table;
pub mod quic;
mod session;
mod state;
mod structure;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

pub use composition::ConnectionDriver;

/// The largest capacity this endpoint lets the peer's encoder give the
/// dynamic table, which SETTINGS_QPACK_MAX_TABLE_CAPACITY tells the peer
/// ([RFC 9204 §5]): 0 for now, so the table stays empty. The table of the
/// decoder holds it, and what sends it and what limits the peer's encoder
/// stream read it from there.
///
/// [RFC 9204 §5]: https://www.rfc-editor.org/rfc/rfc9204.html#section-5
pub(crate) const MAXIMUM_TABLE_CAPACITY: sakuya_var_int::VarInt = sakuya_var_int::VarInt::ZERO;
