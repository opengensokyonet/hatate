//! In-memory test doubles for a connection: a pair of QUIC layers whose
//! streams, unidirectional and bidirectional, are in-memory pipes.
//!
//! The two ends of a [`memory_layers`] pair are the endpoints of one QUIC
//! connection: what one opens, the other accepts. A test either runs a
//! driver on each end, or runs one on one end and plays the peer on the
//! other through the methods of [`MemoryLayer`] and its streams.
//!
//! [`decode_headers`] and [`encode_headers`] read and write the field section
//! of a HEADERS frame as the reader and the writer of a request stream do,
//! against a table that the caller gives.
mod head;
mod memory;

pub use head::{HeadersFailure, HeadersOutcome, decode_headers, encode_headers};
pub use memory::{
    Interruption, MemoryBidirectionalStream, MemoryLayer, MemoryLayerError, MemoryLayerFuture,
    MemoryPrefixError, MemoryReadError, MemoryReceiveStream, MemoryResetError, MemorySendStream,
    MemoryWriteError, closed_by_peer, closed_here, memory_layers,
};
