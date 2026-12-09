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

mod body;
mod client;
mod clock;
mod codeless;
mod composition;
pub mod error;
mod handle;
mod head;
mod headers;
mod message;
mod method_slot;
mod peer;
mod qpack_table;
pub mod quic;
mod request;
mod request_reader;
mod request_writer;
mod response_head;
mod server;
mod session;
mod shared;
mod state;
mod structure;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

pub use body::{BodyReadError, BodyReader, BodyWriteError, BodyWriter};
pub use client::{ReceiveResponseError, ReceivedResponse, ResponseReceiver, SentRequest};
pub use composition::ConnectionDriver;
pub use handle::{AcceptRequestError, CloseError, ConnectionHandle, SendRequestError};
pub use headers::{
    Headers, HeadersKind, PseudoHeaders, RequestHeadFromHeadersError, RequestPseudoHeaders,
    ResponsePseudoHeaders, WrongPseudoHeadersError,
};
pub use request_reader::{
    Data, DataPayload, ReadRequestStreamError, ReceivedRequestFrame, RequestStreamFrame,
    RequestStreamReader,
};
pub use request_writer::{
    ConnectionSpecificFieldName, DataPayloadSink, FinishRequestStreamError, RequestStreamWriter,
    WriteRequestStreamError,
};
pub use response_head::{
    FinalResponseHead, FinalResponseHeadError, FinalStatus, InformationalStatus,
    InterimResponseHead, InterimResponseHeadError,
};
pub use server::{ReceivedRequest, ResponseSender, SendResponseError};
pub use shared::{SharedConnection, SharedConnectionDriver};

/// The largest capacity this endpoint lets the peer's encoder give the
/// dynamic table, which SETTINGS_QPACK_MAX_TABLE_CAPACITY tells the peer
/// ([RFC 9204 §5]). The table of the decoder holds it, and what sends it and
/// what limits the peer's encoder stream read it from there.
///
/// [RFC 9204 §5]: https://www.rfc-editor.org/rfc/rfc9204.html#section-5
pub(crate) const MAXIMUM_TABLE_CAPACITY: sakuya_var_int::VarInt =
    sakuya_var_int::VarInt::from_u32(4096);

/// The most streams the peer's encoder may leave blocked on the dynamic
/// table at once, which SETTINGS_QPACK_BLOCKED_STREAMS tells the peer
/// ([RFC 9204 §2.1.2], [RFC 9204 §5]). A blocked stream holds the payload of
/// its field section, at most [`MAXIMUM_FIELD_SECTION_PAYLOAD`] long, in
/// memory until the table has the entries it needs, so the field sections
/// buffered this way are no more than this many payloads.
///
/// [RFC 9204 §2.1.2]: https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2
/// [RFC 9204 §5]: https://www.rfc-editor.org/rfc/rfc9204.html#section-5
pub(crate) const MAXIMUM_BLOCKED_STREAMS: sakuya_var_int::VarInt =
    sakuya_var_int::VarInt::from_u32(16);

/// The most instructions of this endpoint's decoder that wait to be written
/// to the QPACK decoder stream while a write is held up. A peer that gives
/// the stream no room to write while it keeps opening streams makes the
/// instructions pile up, and the connection fails with H3_EXCESSIVE_LOAD when
/// they pass this; while nothing is held up, the call that writes takes
/// whatever was queued at its next turn.
pub(crate) const MAXIMUM_PENDING_DECODER_INSTRUCTIONS: usize = 1024;

/// The largest field section this endpoint takes, which
/// SETTINGS_MAX_FIELD_SECTION_SIZE tells the peer ([RFC 9114 §4.2.2]). The
/// size of a field section is the sum of the sizes of its fields, each the
/// length of its name and of its value, and 32 ([RFC 9114 §4.2.2]), counted
/// on the uncompressed fields: the decoders of the sections count it, and
/// one over the limit is malformed ([RFC 9114 §10.5.1]).
///
/// [RFC 9114 §4.2.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2.2
/// [RFC 9114 §10.5.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-10.5.1
pub(crate) const MAXIMUM_FIELD_SECTION_SIZE: u32 = 16_384;

/// The longest payload of a HEADERS frame this endpoint reads: 4 times
/// [`MAXIMUM_FIELD_SECTION_SIZE`]. It only bounds what is buffered; whether
/// the section is over the limit is for the decoder to tell, on the
/// uncompressed fields, since the size of the encoding is not the size of the
/// section: a Huffman-coded byte takes up to 30 bits, which is less than 4
/// bytes, and the 32 octets counted for each field line cover the rest of its
/// encoding. A payload longer than this holds a section over the limit
/// whatever it holds, and is turned away without being read.
pub(crate) const MAXIMUM_FIELD_SECTION_PAYLOAD: u32 = 4 * MAXIMUM_FIELD_SECTION_SIZE;
