//! The in-memory pair of QUIC layers.
mod layer;
mod pipe;
#[cfg(test)]
mod tests;

pub use layer::{
    MemoryBidirectionalStream, MemoryLayer, MemoryLayerError, MemoryLayerFuture, memory_layers,
};
pub use pipe::{MemoryReadError, MemoryReceiveStream, MemorySendStream, MemoryWriteError};
