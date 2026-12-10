//! An HTTP/3 connection as a nitori driver.
#![feature(associated_type_defaults)]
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
mod config;
pub mod error;
mod handle;
mod head;
mod headers;
mod message;
mod method_slot;
mod peer;
mod policy;
mod qpack_table;
pub mod quic;
mod request;
mod request_reader;
mod request_writer;
mod session;
mod shared;
mod state;
mod structure;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

pub use composition::ConnectionDriver;
pub use config::{
    ConnectionChoices, ConnectionConfig, EncoderPolicyOf, LayerChoices, LayerOf, QpackConfig,
};
pub use handle::{AcceptRequestError, CloseError, ConnectionHandle, OpenRequestError};
pub use headers::{
    Headers, HeadersKind, PseudoHeaders, RequestHeadFromHeadersError, RequestPseudoHeaders,
    ResponsePseudoHeaders, WrongPseudoHeadersError,
};
pub use policy::{DefaultDynamicTablePolicy, DynamicTablePolicy, InsertCandidate, NameListPolicy};
pub use request_reader::{
    Data, DataPayload, ReadRequestStreamError, ReceivedRequestFrame, ReleasedReceiveStream,
    RequestStreamFrame, RequestStreamReader,
};
pub use request_writer::{
    ConnectionSpecificFieldName, DataPayloadSink, FinishRequestStreamError, RequestStreamWriter,
    WriteRequestStreamError,
};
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
/// ([RFC 9204 §2.1.2], [RFC 9204 §5]). A stream is counted as blocked once
/// its reader has read the prefix of the field section and finds the table
/// short of the entries it needs; only the prefix is read, and the rest of
/// the payload stays on the stream, in the flow control window of the
/// transport, until the table has them.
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
