//! Helpers for the tests: driving connections by hand and writing what a
//! peer sends.
#![allow(dead_code, reason = "each test file uses some of the helpers")]
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};

use hatate_connection::{
    ConnectionDriver,
    test_support::{MemoryLayer, MemorySendStream, memory_layers},
};
use hatate_wire::{Role, error_code::ErrorCode};

/// Polls a future once with a waker that does nothing: the connections
/// are woken by the streams they wait on, and the tests poll again.
pub fn poll_once<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
    Pin::new(future).poll(&mut Context::from_waker(Waker::noop()))
}

/// Polls the connections in turn until nothing changes any more.
pub fn settle(drivers: &mut [&mut ConnectionDriver<MemoryLayer>]) -> Vec<bool> {
    let mut ended = vec![false; drivers.len()];
    for _ in 0..30 {
        for (driver, ended) in drivers.iter_mut().zip(&mut ended) {
            if !*ended {
                *ended = poll_once(*driver).is_ready();
            }
        }
    }
    ended
}

/// A connection of an endpoint in `role`, whose peer is played by the
/// test through the other layer, and a handle on its own layer.
pub struct Played {
    pub driver: ConnectionDriver<MemoryLayer>,
    /// The layer of the connection, to see how the connection closed.
    pub observer: MemoryLayer,
    /// The layer of the peer.
    pub peer: MemoryLayer,
}

pub fn played(role: Role) -> Played {
    let (client, server) = memory_layers();
    let (own, peer) = match role {
        Role::Client => (client, server),
        Role::Server => (server, client),
    };
    Played {
        driver: ConnectionDriver::new(own.clone(), role),
        observer: own,
        peer,
    }
}

impl Played {
    pub fn settle(&mut self) -> bool {
        settle(&mut [&mut self.driver])[0]
    }

    /// The code the connection closed its layer with, if it did.
    pub fn closed_with(&self) -> Option<ErrorCode> {
        self.observer.closed().map(|(by_this_end, code)| {
            assert!(by_this_end, "the connection closed it, not the peer");
            code
        })
    }

    /// Opens a stream as the peer, with `bytes` written to it.
    pub fn peer_stream(&self, bytes: &[u8]) -> MemorySendStream {
        let stream = self.peer.open_unidirectional();
        stream.write(bytes);
        stream
    }
}

/// The start of a control stream of the peer: its type and an empty
/// SETTINGS frame.
pub const CONTROL_WITH_SETTINGS: [u8; 3] = [0x00, 0x04, 0x00];
