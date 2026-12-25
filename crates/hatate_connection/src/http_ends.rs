//! The HTTP components of the two ends of a request stream, read by decoding
//! and written by encoding.
//!
//! A component ([`HttpReceive`], [`HttpSend`]) holds the stream and what is
//! known of the message. An end that has one lends it
//! ([`LendHttpReceive`], [`LendHttpSend`]) as an opaque view, and
//! [`RequestStreamReader`] and [`RequestStreamWriter`] are accesses to what
//! any such end lends. The frames are values of `nitori_codec`.
//!
//! - `receive`, `send`: the two components and their capabilities.
//! - `composed`: the components in the ends made of one component for each
//!   protocol part.
//! - `let_go`: what the components do when they are dropped, on their own or
//!   with their end.
//! - `lend`: reaching the receiving component through the views of an access.
//! - `frame`: the frames, and decoding one.
//! - `section`: reading the field section of a HEADERS frame.
//! - `collect`: building a head with the builder of the application.
//! - `content`, `data_stream`: the payload of a DATA frame, and those of all
//!   DATA frames as one stream.
//! - `headers`, `data`: the frames that are encoded.
//! - `data_frame_writer`: DATA frames from payloads that the application
//!   buffers.
//! - `release`: handing the streams out.
//! - `status`: what the components know of the message and the request.
//! - `response`: the responses of a protocol part that owns the exchange.
mod collect;
mod composed;
mod content;
mod data;
mod data_frame_writer;
mod data_stream;
mod frame;
mod headers;
mod lend;
mod let_go;
mod receive;
mod release;
mod response;
mod section;
mod send;
mod status;

/// Of a type that names `T` and holds none.
type Marker<T> = core::marker::PhantomData<fn(T) -> T>;

pub use receive::{HttpReceiveView, LendHttpReceive};
pub use send::{HttpSendView, LendHttpSend};

#[allow(
    unused_imports,
    reason = "not all of what an application names is named in this crate"
)]
pub use self::{
    collect::CollectHeaders,
    content::{ContentSource, ContentView},
    data::{
        Data, DataFrameHead, DataPayloadSink, DataPayloadSource, DataPayloadView, WholeDataSink,
        WriteDataPayloadError,
    },
    data_frame_writer::{DataFrameWriter, DataFrameWriterView, DataFramesSink, WriteDataFrame},
    data_stream::{DataStreamReader, NextDataFrame},
    frame::{DataPayload, FrameOf, HttpFamily, NextFrame, ReceivedHeaders, RequestStreamFrame},
    headers::HeadersFrame,
    receive::{HttpReceive, HttpReceiveEnd, HttpReceiveSource, RequestStreamReader},
    response::{CheckedHeaders, EncodedHeaders, HeadersWritten, read_response_with},
    send::{HttpSend, HttpSendEnd, HttpSendSource, RequestStreamWriter},
};

#[cfg(test)]
mod tests;
