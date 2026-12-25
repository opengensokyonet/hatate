//! The in-memory pair of QUIC layers.
mod interruption;
mod layer;
mod locked;
mod pipe;
#[cfg(test)]
mod tests;

pub use interruption::Interruption;
pub use layer::{
    MemoryBidirectionalStream, MemoryLayer, MemoryLayerError, MemoryLayerFuture, closed_by_peer,
    closed_here, memory_layers,
};
pub use pipe::{
    MemoryPrefixError, MemoryReadError, MemoryReceiveStream, MemoryResetError, MemorySendStream,
    MemoryWriteError,
};
