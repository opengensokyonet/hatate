//! A session can be shared without lending its CONNECT stream. Application
//! data uses the HTTP/3 connection, including before the session driver starts.
use super::{
    Layer, Receive, Send, SessionAddress, StreamsEndedError, WebTransportConnection,
    opening::{Access, Failure, Options, SharedUnidirectionalStreamError},
};
use crate::{Session, WtDatagramReceiver, WtDatagramSender};
use hatate_connection::{
    RequestStreamRole,
    error::SharedBidirectionalStreamError,
    quic::{BidirectionalStream, StreamCredit, StreamDirection, StreamId},
};

/// The operations that can be shared between tasks on the same session.
/// Each copy can send and receive HTTP datagrams, and open and accept
/// WebTransport data streams. Each incoming item goes to one task.
///
/// Obtain a copy with [`Session::share`] during the handshake, or take
/// [`RunningSession::session`](crate::RunningSession::session) at startup.
/// An existing copy remains usable across startup. It does not keep the
/// session active. Copies cannot perform
/// the handshake, drive the CONNECT stream, or start a second session driver.
pub struct SharedSession<S: WebTransportConnection> {
    address: SessionAddress<S>,
    sender: WtDatagramSender<S>,
    receiver: WtDatagramReceiver<S>,
}

impl<S: WebTransportConnection> Clone for SharedSession<S> {
    fn clone(&self) -> Self {
        Self {
            address: self.address.clone(),
            sender: self.sender.clone(),
            receiver: self.receiver.clone(),
        }
    }
}

// Both the handshake owner and every shared session expose these operations.
// Only the connection and stream ID accompany an individual stream. Holding
// a stream alone must not retain a queue of datagrams.
macro_rules! data_streams {
    () => {
        /// Check both session and QUIC stream limits without reserving a number.
        /// This does not test the byte budget of any sending direction.
        ///
        /// # Errors
        ///
        /// [`StreamAccessError`](crate::StreamAccessError) if the session
        /// ended or the transport failed.
        pub fn can_open(&self, direction: StreamDirection) -> Result<bool, Access<S>>
        where
            Layer<S>: StreamCredit,
        {
            self.address().can_open(direction)
        }

        /// Wait for both session and QUIC stream credit. Another caller can take the
        /// available number before this caller opens its stream.
        ///
        /// # Errors
        ///
        /// [`StreamAccessError`](crate::StreamAccessError) if the session
        /// ended or the transport failed.
        pub async fn wait_for_credit(&self, direction: StreamDirection) -> Result<(), Access<S>>
        where
            Layer<S>: StreamCredit,
        {
            self.address().wait_for_credit(direction).await
        }

        /// Open a unidirectional stream using the default header options.
        ///
        /// # Errors
        ///
        /// As for [`open_unidirectional_with`](Self::open_unidirectional_with).
        pub async fn open_unidirectional(
            &self,
        ) -> Result<Send<S>, Failure<S, SharedUnidirectionalStreamError>> {
            self.open_unidirectional_with(Options::<S>::default()).await
        }

        /// Reserve a session slot before waiting for QUIC stream credit.
        /// Cancelling the wait returns the slot. No body credit is needed.
        /// The first write uses these options for the complete stream header.
        /// Application writes, FIN and reset cannot overtake that write.
        ///
        /// # Errors
        ///
        /// [`OpenError`](crate::OpenError) if the session ended, opening
        /// failed, the layer refused the prefix or the original end was shared.
        pub async fn open_unidirectional_with(
            &self,
            options: Options<S>,
        ) -> Result<Send<S>, Failure<S, SharedUnidirectionalStreamError>> {
            self.address().open_unidirectional_with(options).await
        }

        /// Open both directions using the default header options.
        ///
        /// # Errors
        ///
        /// As for [`open_bidirectional_with`](Self::open_bidirectional_with).
        pub async fn open_bidirectional(
            &self,
        ) -> Result<
            BidirectionalStream<Receive<S>, Send<S>>,
            Failure<S, SharedBidirectionalStreamError>,
        > {
            self.open_bidirectional_with(Options::<S>::default()).await
        }

        /// Open both directions, selecting options for the initial write.
        /// Only stream credit can delay the open. The reply has no header
        /// and becomes readable once the local handshake succeeds.
        ///
        /// # Errors
        ///
        /// [`OpenError`](crate::OpenError) if the session ended, opening
        /// failed, the layer refused the prefix or a local end was shared.
        pub async fn open_bidirectional_with(
            &self,
            options: Options<S>,
        ) -> Result<
            BidirectionalStream<Receive<S>, Send<S>>,
            Failure<S, SharedBidirectionalStreamError>,
        > {
            self.address().open_bidirectional_with(options).await
        }

        /// Take the next incoming unidirectional stream, waiting for local
        /// establishment first. Cancelling the wait takes no stream.
        ///
        /// # Errors
        ///
        /// [`StreamsEndedError`] if the handshake was rejected or the session ended.
        pub async fn accept_unidirectional(&self) -> Result<Receive<S>, StreamsEndedError> {
            self.address().accept_unidirectional().await
        }

        /// Take both directions of a peer-initiated bidirectional stream,
        /// waiting for local establishment first. Cancelling takes no stream.
        ///
        /// # Errors
        ///
        /// [`StreamsEndedError`] if the handshake was rejected or the session ended.
        pub async fn accept_bidirectional(
            &self,
        ) -> Result<BidirectionalStream<Receive<S>, Send<S>>, StreamsEndedError> {
            self.address().accept_bidirectional().await
        }
    };
}

impl<S: WebTransportConnection> SharedSession<S> {
    const fn address(&self) -> &SessionAddress<S> {
        &self.address
    }

    /// The complete CONNECT stream ID of this session.
    pub const fn id(&self) -> StreamId {
        self.address.session
    }

    /// Send from declaration until rejection or termination, unless a side of
    /// the CONNECT stream closed before the declaration
    /// ([`Session::declare`]). Sending borrows the handle mutably, so each task
    /// has a clone.
    pub const fn datagram_sender(&self) -> &WtDatagramSender<S> {
        &self.sender
    }

    /// Receive datagrams after the local handshake succeeds. An established
    /// session's existing queue remains available after termination. There are
    /// none if a side of the CONNECT stream closed before the declaration
    /// ([`Session::declare`]). Receiving borrows the handle mutably, so each
    /// task has a clone.
    pub const fn datagram_receiver(&self) -> &WtDatagramReceiver<S> {
        &self.receiver
    }

    data_streams!();
}

impl<S: WebTransportConnection, R: RequestStreamRole> Session<S, R> {
    /// Share data streams and datagrams with another task. The calling
    /// session keeps both directions of CONNECT and the right to start the driver.
    pub fn share(&self) -> SharedSession<S> {
        SharedSession {
            address: self.address(),
            sender: self.datagram_sender().clone(),
            receiver: self.datagram_receiver().clone(),
        }
    }

    data_streams!();
}
