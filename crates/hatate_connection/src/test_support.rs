//! In-memory test doubles for a connection: a pair of QUIC layers whose
//! streams, unidirectional and bidirectional, are in-memory pipes.
//!
//! The two ends of a [`memory_layers`] pair are the endpoints of one QUIC
//! connection: what one opens, the other accepts. A test either runs a
//! driver on each end, or runs one on one end and plays the peer on the
//! other through the methods of [`MemoryLayer`] and its streams.
//!
//! [`decode_head`] and [`encode_head`] read and write the field section of a
//! message head against a table that the caller gives.
mod head;
mod memory;

pub use head::{HeadFailure, HeadKind, HeadOutcome, MessageHead, decode_head, encode_head};
pub use memory::{
    MemoryBidirectionalStream, MemoryLayer, MemoryLayerError, MemoryLayerFuture, MemoryReadError,
    MemoryReceiveStream, MemorySendStream, MemoryWriteError, memory_layers,
};
