//! HTTP components own one direction of the stream and lend opaque views
//! to the frame codecs. DATA payloads can retain the component or a borrow.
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

mod receive;
mod received;
mod release;
mod response;
mod section;
mod send;
mod send_connection;
mod status;
mod write_error;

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
    data_stream::{DataStreamReader, IntoDataStreamError, NextDataFrame},
    frame::{DataPayload, FrameOf, HttpFamily, RequestStreamFrame},
    headers::HeadersFrame,
    into_headers::IntoHeaders,
    read_error::{ReadRequestStreamError, RequestAbortedError},
    receive::{HttpReceive, HttpReceiveSource, HttpReceiveView},
    received::{PseudoHeaderSource, ReceivedFieldLine, ReceivedStart},
    release::{IntoStreamError, ReleasedReceiveStream},
    response::{CheckedHeaders, EncodedHeaders, HeadersWritten, read_response_with},
    send::{HttpSend, HttpSendSource, HttpSendView},
    send_connection::SendSharedConnection,
    write_error::{ConnectionSpecificFieldName, FinishRequestStreamError, WriteRequestStreamError},
};
pub(crate) use self::{
    composed::HttpStreamEnds,
    let_go::stop_on_drop,
    received::{ReceivedLineOf, StartOf},
};

#[cfg(test)]
pub(crate) mod tests;
