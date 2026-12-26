//! An HTTP/3 connection ([RFC 9114]) as a [nitori] driver.
//!
//! The connection opens this endpoint's control stream, with SETTINGS, and its
//! QPACK encoder and decoder streams, accepts the peer's unidirectional
//! streams, reads the peer's control stream (SETTINGS, GOAWAY, MAX_PUSH_ID)
//! and QPACK streams, and discards a stream of an unknown type. It reads the
//! start of each request a client opens on a bidirectional stream, skipping
//! reserved and unclaimed unknown extension frames before reading the type and
//! the length of its first recognized frame and no more. A server turns away a
//! request whose first recognized frame it reads after its GOAWAY names the
//! stream, refuses a stream that ends at a frame boundary before any
//! recognized frame as incomplete (H3_REQUEST_INCOMPLETE), and fails the
//! connection for one that starts with a DATA frame. When the peer breaks a
//! rule of them, the connection closes with the code of RFC 9114 §8 or
//! RFC 9204 §6.
//!
//! It uses QUIC through the [`QuicLayer`](quic::QuicLayer) interface, which is
//! defined here and has an in-memory implementation behind the `test-support`
//! feature. The package works with `no_std` and an allocator; the `std` feature
//! makes the driver `Send` when the layer, its streams and the futures of its
//! methods are.
//!
//! # QPACK
//!
//! The decoder has a dynamic table of up to 4096 octets, which the peer's
//! encoder fills through the encoder stream and the field sections of requests,
//! responses and trailers are read against. A section that needs entries the
//! table has not received yet waits for them, for as many as 16 streams at a
//! time. The decoder tells the peer's encoder what it read, and which streams
//! it stopped reading, on its decoder stream.
//!
//! The encoder uses the peer's dynamic table without blocking streams: it
//! references only acknowledged entries, within the Known Received Count. It is
//! guided by per-line `FieldIndexing` policies and a pluggable
//! [`DynamicTablePolicy`], which decides on insertions and references (default [`NameListPolicy`], configured through
//! [`ConnectionChoices`] and [`ConnectionConfig`]), with a single batch in
//! flight on its encoder stream as backpressure. It keeps the entries it
//! inserts in a record queue chosen through
//! [`ConnectionChoices::EncoderTableStorage`] (by default the
//! `RingRecordQueue` of `nitori_buffer`), and asks the queue before evicting
//! anything. An entry the queue would not take is not inserted, and the field
//! is written as a literal.
//!
//! # Handles
//!
//! The application reaches the connection through handles. The host puts the
//! [`ConnectionDriver`] in a `nitori_sync::SharedState` wrapper of its choice
//! (`Rc<RefCell<…>>`, or `Arc<Mutex<…>>` with the `std` feature), spawns a
//! [`SharedConnectionDriver`] on a clone, which completes with how the
//! connection ended, and gives the application a [`ConnectionHandle`] on
//! another. A client opens a request with
//! [`open_request`](ConnectionHandle::open_request) and a server takes one with
//! [`accept_request`](ConnectionHandle::accept_request). The handle also sends
//! GOAWAY, closes the connection, and shows what the peer's SETTINGS and GOAWAY
//! said: [`peer_settings`](ConnectionHandle::peer_settings) waits for the
//! SETTINGS frame, and
//! [`with_peer_control`](ConnectionHandle::with_peer_control) gives the original
//! widths and read metadata of the accepted SETTINGS frame and recognized
//! parameters and of the most recent valid GOAWAY and MAX_PUSH_ID. Only those
//! records are kept.
//!
//! A QUIC layer for a part that needs the peer to have enabled RESET_STREAM_AT,
//! such as WebTransport over HTTP/3 (draft-ietf-webtrans-http3-17), also
//! implements [`quic::ResetStreamAtLayer`].
//!
//! # Requests and responses
//!
//! [`open_request`](ConnectionHandle::open_request) and
//! [`accept_request`](ConnectionHandle::accept_request) give a
//! [`RequestStreamReader`] and a [`RequestStreamWriter`], over the two ends of
//! the stream. A [`ReceiveEnd`] and a [`SendEnd`] hold what each protocol part
//! put in them, and always an HTTP component, [`HttpReceive`] and [`HttpSend`],
//! which has the stream. A reader or a writer works on anything that lends such
//! a component ([`HttpReceiveEnd`], [`HttpSendEnd`]): the end that the
//! connection made, an end that other components were taken out of, the
//! component alone, or a borrow of one of them.
//!
//! Both ends carry the local role. On the client, [`SendEnd<S, Client>`](SendEnd)
//! sends the request and [`ReceiveEnd<S, Client>`](ReceiveEnd) receives the
//! response; on the server the directions are swapped. A function that works
//! with either pair can use one `R:` [`RequestStreamRole`]. Each end can be used
//! as soon as the pair is handed over, and
//! [`SendEnd::is_paired_with`] tells whether two ends are those of one stream.
//! The request direction publishes the method classification used to interpret
//! the response. Only the response direction records the final status.
//!
//! The frames are values that the traits of `nitori_codec` decode from the
//! reader and encode into the writer. This server answers a request with what
//! it sent:
//!
//! ```
//! use core::num::NonZeroUsize;
//! use std::{cell::RefCell, rc::Rc};
//! use hatate_connection::{
//!     ConnectionDriver, ConnectionHandle, Data, Headers, HeadersFrame, LayerChoices,
//!     RequestStreamFrame, quic::BidirectionalStream, test_support::MemoryLayer,
//! };
//! use nitori_codec::EncodeInto as _;
//! use nitori_io::ReadChunkExt as _;
//!
//! type Shared = Rc<RefCell<ConnectionDriver<LayerChoices<MemoryLayer>>>>;
//!
//! async fn echo(connection: &ConnectionHandle<Shared>, response: &Headers) -> Option<()> {
//!     let BidirectionalStream { receive: mut reader, send: mut writer } =
//!         connection.accept_request().await.ok()?;
//!     HeadersFrame(response).encode_into(&mut writer).await.ok()?;
//!     while let Some(frame) = reader.next_frame::<Headers>().await.ok()? {
//!         match frame {
//!             // The head of the request, and the trailers.
//!             RequestStreamFrame::Headers(received) => drop(received.headers.ok()?),
//!             RequestStreamFrame::Data(mut payload) => {
//!                 while let Some(read) = payload.read_chunk(NonZeroUsize::MAX).await.ok()? {
//!                     Data(read.chunk).encode_into(&mut writer).await.ok()?;
//!                 }
//!             }
//!         }
//!     }
//!     writer.finish().ok()
//! }
//! ```
//!
//! The documentation of [`RequestStreamReader`] and [`RequestStreamWriter`]
//! states the checks, what dropping or cancelling does, and the errors. A
//! [`Headers`] is made from a [`RequestHead`] or a [`ResponseHead`] of
//! `iku_semantics` with `Headers::from`, which leaves out what HTTP/3 does not
//! carry, and converts back with `TryFrom`. Code generic over the connection
//! gets `Send` futures by bounding it with [`SendSharedConnection`].
//! `into_stream` and `into_send_stream` give the streams up.
//!
//! # Reading request stream frames
//!
//! [`next_frame`](RequestStreamReader::next_frame) gives the next frame, a
//! [`RequestStreamFrame`]: a HEADERS frame as [`ReceivedHeaders`], with the
//! head that the builder chosen by the caller made of it, or a DATA frame as a
//! [`DataPayload`]. A reader also becomes a [`DataStreamReader`], which lends the
//! DATA frames as one stream of bytes, the data stream of RFC 9297 §3.1.
//!
//! `next_frame::<Headers>()` collects the library's [`Headers`]. An application
//! can name a type of its own with a [`BuildHeaders`] implementation for the
//! head and trailers. By default the builder receives the typed pseudo-headers
//! followed by the ordinary field lines in order, with the indexing policy of
//! each occurrence.
//!
//! To track where a field came from, select a [`DecoderOrigins`] implementation
//! in [`ConnectionChoices`] and pass an instance in
//! [`QpackConfig::decoder_origins`]. The decoder calls `insert` when adding a
//! dynamic entry and `field` when decoding a line. A line can refer to a
//! previous entry even when it uses only that entry's name. The recorder chooses
//! what to keep for each entry and what to return for each line. The default
//! connection keeps no origin records.
//!
//! A custom recorder gets the stream range of each compressed line and the
//! original reads that overlap it. A read can span two lines; intersect its
//! range with the line's range to locate the relevant bytes. Set
//! [`DecoderOrigins::Capture`] to [`RangesOnly`] to omit those read segments.
//! Encoder instructions still carry metadata for each field.
//!
//! Set [`BuildHeaders::Start`] and [`BuildHeaders::Line`] to choose what reaches
//! `begin` and `push`. The reader converts [`ReceivedStart`] and
//! [`ReceivedFieldLine`] with `From`. The start includes the HEADERS frame
//! header, the QPACK prefix and any recorded pseudo-headers in wire order. The
//! conversion borrows the frame's type and length metadata; choosing the owned
//! `ReceivedStart` clones those two values and moves the rest. Choosing it
//! alone gives you the frame header and prefix even with the default decoder,
//! which leaves `lines` empty. To retain the pseudo-header names and QPACK
//! representations in wire order without per-entry history or read segments,
//! use a custom recorder with `Capture = RangesOnly`, `Entry = ()` and
//! `Line = ()`. The package's test `tests/receive_metadata/origins.rs` shows
//! both full and selective collection.
//!
//! A builder chooses a storage scheme through `StorageFor` and the request forms
//! of the selected parts. Each field can use its own storage. The built-in
//! decoders require storage that can take a complete `Bytes` value and provide a
//! default replacement. The reader keeps enough information to check a later
//! Host line, and hands its value and policy to `finish` only when there is no
//! explicit authority. Builder callbacks run synchronously and must not
//! reenter the same shared connection. The application receives a local
//! construction error with the consumed HEADERS frame and can keep reading; the
//! reader enforces the HTTP/3 message rules independently.
//!
//! The [`DataPayload`] of a DATA frame borrows the reader until the application
//! releases it, and buffers nothing. Its `header()` method borrows the original
//! type and length, including their encoding widths and separate metadata. Each
//! read of the payload returns the metadata of the bytes it delivers. At the
//! wire layer, `FrameStream::frame_ref()` borrows the metadata of both header
//! fields and `frame()` clones it. Reading or skipping bytes through either
//! payload advances the same cursor.
//!
//! # Writing request stream frames
//!
//! `HeadersFrame(head).encode_into(&mut writer)` writes a HEADERS frame
//! ([`HeadersFrame`]) and `Data(payload).encode_into(&mut writer)` a whole DATA
//! frame ([`Data`]). For DATA, pass a byte slice, array, `Vec<u8>`, `Bytes` or
//! `BytesMut` directly; it is made an access with
//! `nitori_call::IntoReceiverAccess`, which leaves an existing access unchanged.
//! Wrap an encodable value with `nitori_io::KnownLen` in
//! `nitori_call::DirectAccess`, or use `nitori_codec::payload::Chunks` to stream
//! a source with an exact remaining length. If the length query fails, the
//! writer is still usable and has written no part of the frame.
//!
//! [`DataFrameHead`] writes the head of a DATA frame alone, and gives a sink for
//! the octets of its payload. To write content in DATA frames of a size the
//! application chooses without allocating, see
//! [`data_frame_writer`](RequestStreamWriter::data_frame_writer).
//!
//! A HEADERS input implements [`frame::IntoHeaders`]. It provides typed
//! pseudo-headers and ordinary field lines in order. Names and values can each
//! use their own segmented storage. The indexing policies apply to
//! pseudo-headers as well as ordinary lines. A direct HTTP/3 head keeps a Host
//! line, which must agree with any explicit authority; converting a semantic
//! head with an authority uses the target and omits Host. The writer consumes
//! the input once and does not return it on failure. To keep a [`Headers`] value
//! for a retry, pass `HeadersFrame(&head)`. Rejection by the HTTP checks
//! leaves the writer usable. Abandoning a write in progress can leave it inside
//! a frame.
//!
//! A dynamic table policy borrows a candidate's name and value through `AsBuf`.
//! Call `as_buf()` for an independent cursor on each pass; a cursor's first
//! chunk may cover only part of the name or value. The table copies the name and
//! value of an entry it inserts into its storage and keeps nothing of the input;
//! a literal waiting to be written shares its input until it is written or
//! abandoned. The encoder accesses and drops field storage and calls the
//! dynamic table policy while borrowing the shared connection, so byte cursors,
//! destructors and policy callbacks must not reenter that connection. Eviction
//! requires both acknowledgment of the insertion and release of every
//! outstanding field section reference.
//!
//! # Protocol parts
//!
//! A connection composition pairs its QUIC and QPACK choices with an ordered
//! list of protocol parts, combined from left to right starting with [`Http`].
//! The connection uses the same ordered list of wire parts for SETTINGS, stream
//! starts and frame checks. Parts that add settings only contribute no stream
//! alternative at run time. A list that includes WebTransport rejects a
//! misplaced 0x41 immediately, even without a following byte; an ordinary frame
//! still needs its Length field before the reader reports a misplaced type. A
//! stream that a request reader gave up keeps the list of its connection.
//!
//! Passing the choices directly to [`ConnectionDriver`] selects HTTP alone. It
//! ignores the extended CONNECT setting and rejects `:protocol` as an unknown
//! pseudo-header. A host that selects extensions declares its composition with
//! [`composition!`], which lists the parts by the paths of their types after
//! `Http` and implements the composition for a local type of the host:
//! `composition!(impl for Mine: Choices, [Http, hatate_connection_extended_connect::Part]);`
//! selects extended CONNECT (RFC 9220) for `ConnectionDriver<Mine>`. A part can
//! bring a driver part of its own, with state and calls on the connection; the
//! macro composes it after those of HTTP/3.
//!
//! Each part fills its own settings. `ConnectionDriver::with_settings` takes the
//! parameters of the parts as a list with one entry per part of the composition
//! (`()` for `Http`), such as `list![(), Settings::default()]`, and
//! `with_config` uses the default of each part. A part with a driver part builds
//! it from its share of its parameters.
//!
//! # 0-RTT
//!
//! A connection can use the layer on which a client sends 0-RTT data. If the
//! server rejects that data, the connection ends with
//! [`ConnectionEnd::LayerEnded`](error::ConnectionEnd::LayerEnded) and
//! [`LayerEnd::ZeroRttRejected`](quic::LayerEnd::ZeroRttRejected). The
//! application starts another connection on the layer that follows, and sends
//! its requests again.
//!
//! An attacker can replay requests sent in 0-RTT ([RFC 9114 §10.9]). The
//! connection sends every request it is given and does not look at the method.
//! The application decides which requests can be repeated. Without other
//! information only those with a safe method can ([RFC 8470 §4]), and the
//! others wait until the handshake has completed.
//!
//! A client does not remember the settings that the server sent on an earlier
//! connection. Until the server's SETTINGS frame arrives, the defaults apply
//! ([RFC 9114 §7.2.4.2]). So the dynamic table of QPACK, extended CONNECT and
//! HTTP Datagrams are not used in 0-RTT.
//!
//! Other clients do remember them, and a server must reject 0-RTT unless its
//! settings still allow all that the remembered ones did. QUIC decides about
//! 0-RTT before the connection exists, so this is up to the application of the
//! server. The documentation of `hatate_quic_sakuya` shows how.
//!
//! # Shared stream ends
//!
//! The ends a `QuicLayer` hands to HTTP/3 implement [`nitori_sync::IsExclusive`]. An
//! exclusive end has one holder able to operate that direction; transport state
//! and the other direction may have owners of their own, and the holder can
//! still share an end later. A shared unidirectional stream from the layer
//! fails the connection with [`error::ConnectionError::SharedStream`] and
//! H3_INTERNAL_ERROR before HTTP/3 reads or writes the stream type.
//!
//! For a bidirectional stream, HTTP/3 checks both original ends before reading
//! the first byte or handing the request to the application. If either end is
//! shared, HTTP/3 requests STOP_SENDING and RESET_STREAM with
//! H3_INTERNAL_ERROR and releases both ends; other requests continue.
//! [`open_request`](ConnectionHandle::open_request) reports this failure as
//! [`OpenRequestError::SharedStream`], whose
//! [`error::SharedBidirectionalStreamError`] identifies the stream and the
//! shared direction, reporting the receiving end first if both are shared. On an
//! incoming stream the dispatcher handles this failure before it can identify a
//! request or a WebTransport session, and a waiting application keeps waiting
//! for a stream of its own.
//!
//! [RFC 8470 §4]: https://www.rfc-editor.org/rfc/rfc8470.html#section-4
//! [RFC 9114]: https://www.rfc-editor.org/rfc/rfc9114.html
//! [RFC 9114 §7.2.4.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4.2
//! [RFC 9114 §10.9]: https://www.rfc-editor.org/rfc/rfc9114.html#section-10.9
//! [nitori]: https://github.com/opengensokyonet/nitori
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
#[cfg(any(test, feature = "std"))]
extern crate std;

mod clock;
mod codeless;
mod composition;
mod config;
mod entry;
pub mod error;
mod exclusive;
mod handle;
mod head;
mod headers;
mod message;
mod origins;
#[allow(
    missing_docs,
    reason = "its calls are public for the hidden driver declarations only, and the fields of a call have no documentation"
)]
mod peer;
mod policy;
pub mod protocol;
mod qpack_table;
pub mod quic;
#[allow(
    missing_docs,
    reason = "its calls are public for the hidden driver declarations only, and the fields of a call have no documentation"
)]
mod request;
mod request_record;
mod request_role;
mod request_stream;
mod reserved_values;
#[allow(
    missing_docs,
    reason = "its calls are public for the hidden driver declarations only, and the fields of a call have no documentation"
)]
mod session;
mod shared;
mod state;
mod stream_ends;
mod structure;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;
mod unwinding;
mod waiters;
mod waiting;
mod wakes;

/// What [`composition!`] writes for [`Http`].
#[doc(hidden)]
pub use crate::__http_part_entry as Http;
pub use composition::{ConnectionDriver, DriverComposition, Http3};
pub use config::{
    ConnectionChoices, ConnectionConfig, DecoderOriginsOf, EncoderPolicyOf, EncoderTableStorageOf,
    LayerChoices, LayerOf, QpackConfig, ReservedValuePolicyOf, StreamShareOf,
};
pub use entry::{ConnectionEnded, ConnectionLoan, KeptOutside, RemainsOfPart};
pub use handle::{AcceptRequestError, CloseError, ConnectionHandle, OpenRequestError};
pub use headers::{
    Headers, HeadersKind, Http, PlainHttp, PseudoHeaders, RequestHead, RequestHeadFromHeadersError,
    RequestPseudoHeaders, ResponseHead, ResponsePseudoHeaders, WrongPseudoHeadersError,
};
pub use origins::{
    DecodedField, DecoderOrigins, FieldCapture, FieldRead, Insertion, RangesOnly, ReferencedEntry,
    WithReadSegments,
};
pub use policy::{
    DefaultDynamicTablePolicy, DynamicTablePolicy, InsertCandidate, NameListPolicy,
    ReferenceCandidate, ReferenceKind,
};
pub use protocol::{
    ConnectionComposition, PartKeeps,
    request_ends::{RequestReceiveStream, RequestSendStream},
};
pub use qpack_table::EncoderEntryMeta;
pub use request_role::{Client, RequestStreamRole, Server};
pub use request_stream::{
    BuildHeaders, CollectHeaders, ConnectionSpecificFieldName, ContentSource, ContentView, Data,
    DataFrameHead, DataFrameWriter, DataFrameWriterView, DataFramesSink, DataPayload,
    DataPayloadSink, DataPayloadSource, DataPayloadView, DataStreamReader,
    FinishRequestStreamError, FrameHeader, FrameOf, HeadersFrame, HttpFamily, HttpReceive,
    HttpReceiveEnd, HttpReceiveSource, HttpReceiveView, HttpSend, HttpSendEnd, HttpSendSource,
    HttpSendView, LendHttpReceive, LendHttpSend, NextDataFrame, NextFrame, PseudoHeaderSource,
    ReadRequestStreamError, ReceivedFieldLine, ReceivedHeaders, ReceivedStart,
    ReleasedReceiveStream, RequestStreamFrame, RequestStreamReader, RequestStreamWriter,
    SendSharedConnection, WholeDataSink, WriteDataFrame, WriteDataPayloadError,
    WriteRequestStreamError,
};
pub use reserved_values::{OneReservedSetting, ReservedValuePolicy};
pub use shared::{SharedConnection, SharedConnectionDriver};
pub use state::{PeerControl, ReceivedControlId, ReceivedSettings};
pub use stream_ends::{
    LookupBy, ReceiveEnd, ReceiveEndFamily, Removed, SendEnd, SendEndFamily, SplitHeadAnd,
    SplitHeadAndBy, TakeBy,
};

/// What a HEADERS frame that this endpoint writes is made of.
pub mod frame {
    pub use crate::request_stream::IntoHeaders;
}

/// The declarations of the driver of a connection, for what
/// [`composition!`] writes and for the driver parts of extensions: the node
/// kinds of the tree, the driver parts of HTTP/3 with their components and
/// calls, and the names their declarations are spelled with. Not for use
/// otherwise; nothing here is stable.
#[doc(hidden)]
pub mod driver_declarations {
    pub use nitori_driver;
    pub use nitori_driver::{
        call::{CallKind, Composition, PartsOf},
        component::{ArgsOf, Build, Component, Part, PartList},
        need::{Mut, Pos, Ref, View},
        nitori_hetero::{
            List,
            list::{HeadTail, List0, NonEmpty, list},
        },
        request::HandleRequest,
    };

    pub use crate::{
        ConnectionComposition, LayerOf, ReservedValuePolicyOf, StreamShareOf,
        clock::StoppedClock,
        composition::{CoreNeeds, DriverComposition},
        protocol::{
            PartDriverArgs,
            streams::{NotRequest, StreamReady},
        },
        quic::StreamId,
        shared::HeldWakes,
        structure::{
            Connection, ConnectionStart, PeerStart, PeerUnidirectional, RequestStart,
            RequestStream, WakePriority,
        },
        unwinding::{Panic, Steps, catch},
        wakes::{ConnectionIdentity, Wakes},
    };

    #[nitori_driver::reexport_declarations(part)]
    pub use crate::composition::{Core, Qpack};
    #[nitori_driver::reexport_declarations(CallKind)]
    pub use crate::peer::PeerStream;
    #[nitori_driver::reexport_declarations(Build, Component, from = crate::composition)]
    pub use crate::qpack_table::QpackTablesOf;
    #[nitori_driver::reexport_declarations(CallKind)]
    pub use crate::request::ReadRequestStart;
    #[nitori_driver::reexport_declarations(Build, Component, from = crate::composition)]
    pub use crate::reserved_values::ReservedValues;
    #[nitori_driver::reexport_declarations(CallKind)]
    pub use crate::session::{
        Accept, AcceptRequests, Closer, LocalStreams, SendDecoderInstructions,
        SendEncoderInstructions,
    };
    #[nitori_driver::reexport_declarations(Build, Component, from = crate::composition)]
    pub use crate::state::{Closing, Incoming, LocalSide, PeerSide, Quic};
    #[nitori_driver::reexport_declarations(HandleRequest)]
    pub use crate::structure::{ConnectionHandler, PeerHandler, RequestHandler};
}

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
