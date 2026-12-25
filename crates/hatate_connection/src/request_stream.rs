//! Reading and writing the messages of a request stream.
//!
//! An HTTP component ([`HttpReceive`], [`HttpSend`]) holds one direction of
//! the stream and what is known of the message there. An end that has one
//! lends it ([`LendHttpReceive`], [`LendHttpSend`]) as an opaque view, and
//! [`RequestStreamReader`] and [`RequestStreamWriter`] are accesses to what
//! any such end lends. The frames are values of `nitori_codec`, decoded from
//! the reader and encoded into the writer.
//!
//! The components and who lends them:
//!
//! - `receive`, `send`: the two components and their capabilities.
//! - `composed`: the components in the ends made of one component for each
//!   protocol part.
//! - `let_go`: what the components do when they are dropped, on their own or
//!   with their end.
//! - `given_up`: when a receiving component lets go of its stream.
//! - `release`: handing the streams out.
//! - `status`: what the components know of the message and the request.
//! - `send_connection`: the connections whose operations are `Send`.
//!
//! Reading:
//!
//! - `reader`: the reader.
//! - `frame`: the frames, and decoding one.
//! - `known_head`: the head of a frame, with the types that a message has.
//! - `section`: reading the field section of a HEADERS frame.
//! - `build`, `received`, `collect`: building a head with the builder of the
//!   application, and what the builder is given.
//! - `lend`: reaching the receiving component through the views of an access.
//! - `content`, `data_stream`: the payload of a DATA frame, and those of all
//!   DATA frames as one stream.
//! - `expected_content`: the DATA frames that a head announces.
//! - `fault`, `read_error`: what a peer did wrong, and the error of a read.
//!
//! Writing:
//!
//! - `writer`: the writer.
//! - `into_headers`: what a HEADERS frame is made of.
//! - `headers`, `data`: the frames that are encoded.
//! - `data_frame_writer`: DATA frames from payloads that the application
//!   buffers.
//! - `checks`: the rules that a frame keeps to be written.
//! - `noting`: writing to the stream, and noting that a frame has begun.
//! - `write_error`: the errors of writing and finishing.
//! - `response`: the responses of a protocol part that owns the exchange.
mod build;
mod checks;
mod collect;
mod composed;
mod content;
mod data;
mod data_frame_writer;
mod data_stream;
mod expected_content;
mod fault;
mod frame;
mod given_up;
mod headers;
mod into_headers;
mod known_head;
mod lend;
mod let_go;
mod noting;
mod read_error;
mod reader;
mod receive;
mod received;
mod release;
mod response;
mod section;
mod send;
mod send_connection;
mod status;
mod write_error;
mod writer;

/// Of a type that names `T` and holds none.
type Marker<T> = core::marker::PhantomData<fn(T) -> T>;

pub use self::{
    build::BuildHeaders,
    collect::CollectHeaders,
    content::{ContentSource, ContentView},
    data::{
        Data, DataFrameHead, DataPayloadSink, DataPayloadSource, DataPayloadView, WholeDataSink,
        WriteDataPayloadError,
    },
    data_frame_writer::{DataFrameWriter, DataFrameWriterView, DataFramesSink, WriteDataFrame},
    data_stream::{DataStreamReader, NextDataFrame},
    frame::{
        DataPayload, FrameHeader, FrameOf, HttpFamily, NextFrame, ReceivedHeaders,
        RequestStreamFrame,
    },
    headers::HeadersFrame,
    into_headers::IntoHeaders,
    read_error::ReadRequestStreamError,
    reader::RequestStreamReader,
    receive::{HttpReceive, HttpReceiveEnd, HttpReceiveSource, HttpReceiveView, LendHttpReceive},
    received::{PseudoHeaderSource, ReceivedFieldLine, ReceivedStart},
    release::ReleasedReceiveStream,
    response::{CheckedHeaders, EncodedHeaders, HeadersWritten, read_response_with},
    send::{HttpSend, HttpSendEnd, HttpSendSource, HttpSendView, LendHttpSend},
    send_connection::SendSharedConnection,
    write_error::{ConnectionSpecificFieldName, FinishRequestStreamError, WriteRequestStreamError},
    writer::RequestStreamWriter,
};
pub(crate) use self::{
    composed::HttpStreamEnds,
    let_go::stop_on_drop,
    received::{ReceivedLineOf, StartOf},
};

#[cfg(test)]
pub(crate) mod tests;
