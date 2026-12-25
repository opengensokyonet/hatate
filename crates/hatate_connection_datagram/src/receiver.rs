//! Receiving the HTTP datagrams of a request stream ([`DatagramReceiver`]).
use core::future::{Future, poll_fn};

use bytes::Bytes;
use nitori_sync::IsExclusive;

use hatate_connection::{
    ConnectionHandle, ConnectionLoan, LayerOf, RequestStreamReader, RequestStreamRole,
    protocol::StreamSide, quic::StreamId,
};
use nitori_driver::nitori_hetero::list_pat;

use crate::{
    DatagramParts, SplitDatagramsError,
    connection::{DatagramConnection, NoDatagramSemanticsError, lend_datagrams},
    ownership::{Acquisition, Share},
};

pub mod delivery;

/// Takes the receiver of HTTP datagrams of a request stream from its reader.
pub trait DatagramReceiveExt<S: DatagramConnection> {
    /// Takes a shared receiver without declaring datagram semantics.
    ///
    /// # Errors
    ///
    /// [`NoDatagramSemanticsError`] if the request explicitly declined
    /// HTTP datagrams.
    fn datagram_receiver(&self) -> Result<DatagramReceiver<S>, NoDatagramSemanticsError>;

    /// Separates this reader and its datagrams. Keeps the current decision
    /// and all existing copies.
    ///
    /// # Errors
    ///
    /// [`SplitDatagramsError`] returns the original reader if the request
    /// explicitly declined HTTP datagrams.
    fn split_datagrams(
        self,
    ) -> Result<DatagramParts<Self, DatagramReceiver<S>>, SplitDatagramsError<Self>>
    where
        Self: Sized;
}

impl<S: DatagramConnection, R: RequestStreamRole> DatagramReceiveExt<S>
    for RequestStreamReader<S, R>
{
    fn datagram_receiver(&self) -> Result<DatagramReceiver<S>, NoDatagramSemanticsError> {
        DatagramReceiver::acquire(self, Acquisition::Copy)
    }

    fn split_datagrams(
        self,
    ) -> Result<DatagramParts<Self, DatagramReceiver<S>>, SplitDatagramsError<Self>> {
        match DatagramReceiver::acquire(&self, Acquisition::Split) {
            Ok(receiver) => Ok(DatagramParts::new(self, receiver.share.origin(), receiver)),
            Err(source) => Err(SplitDatagramsError { end: self, source }),
        }
    }
}

impl<S: DatagramConnection> DatagramReceiver<S> {
    /// Declare the HTTP datagram semantics for both directions of this request.
    /// Use [`crate::DatagramDeclaration::Defer`] to allow early sending while
    /// delivery waits for [`Self::decide`]. Repeating the current declaration
    /// has no effect on queued datagrams or a receiver's decision to stop.
    ///
    /// # Errors
    ///
    /// [`crate::DatagramDecisionError`] if a conflicting declaration is already
    /// in effect, a protocol controls delivery, or the operation is no longer possible.
    pub fn declare(
        &self,
        declaration: crate::DatagramDeclaration,
    ) -> Result<(), crate::DatagramDecisionError> {
        crate::decision::apply(
            &self.connection,
            self.stream,
            crate::decision::Action::Declare(declaration),
        )
    }

    /// Resolve delivery held back by an application declaration.
    /// The first decision applies to all copies. Repeating it succeeds.
    /// Rejection stops both datagram directions without closing the HTTP stream.
    ///
    /// # Errors
    ///
    /// [`crate::DatagramDecisionError`] if there is no matching declaration,
    /// a different decision took effect or the operation is no longer possible.
    pub fn decide(
        &self,
        decision: crate::DatagramDecision,
    ) -> Result<(), crate::DatagramDecisionError> {
        crate::decision::apply(
            &self.connection,
            self.stream,
            crate::decision::Action::Decide(decision),
        )
    }

    fn acquire(
        reader: &RequestStreamReader<S, impl RequestStreamRole>,
        how: Acquisition,
    ) -> Result<Self, NoDatagramSemanticsError> {
        let connection = reader.connection_handle();
        let stream = reader.id();
        let share = lend_datagrams(connection, |loan| -> Result<_, NoDatagramSemanticsError> {
            let attached = match loan {
                ConnectionLoan::Live(list_pat![datagrams, _, _]) => {
                    datagrams.acquire(stream, || {
                        reader.request_abort_handle::<crate::StreamDatagramsRemains<LayerOf<S::Choices>>>(
                            crate::DatagramAuthority::grant(),
                        )
                    })?;
                    datagrams.attached(stream)
                }
                ConnectionLoan::Ended(ended) => {
                    ended.kept.available(stream)?;
                    ended.kept.attached(stream)
                }
            };
            Ok(Share::acquire(attached, StreamSide::Receive, how))
        })?;
        Ok(Self {
            connection: connection.clone(),
            stream,
            share,
        })
    }
}

impl<S: DatagramConnection> IsExclusive for DatagramReceiver<S> {
    fn is_exclusive(&self) -> bool {
        self.share.is_exclusive()
    }
}

/// The receiver of the HTTP datagrams of a request stream ([RFC 9297
/// §2.1]): the payloads the connection kept for the stream, in the order
/// they came.
///
/// It is cloned to receive from more than one task: the clones take from the
/// same queue, and each payload goes to one of them. The connection keeps
/// the datagrams within the bounds of [`Config`](crate::Config), and drops
/// those that come once the receiving side of the stream is closed: when
/// its reader read the stream to its end, was stopped, gave the stream up,
/// failed or was dropped.
///
/// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
pub struct DatagramReceiver<S: DatagramConnection> {
    pub(crate) share: Share,
    connection: ConnectionHandle<S>,
    stream: StreamId,
}

impl<S: DatagramConnection> Clone for DatagramReceiver<S> {
    fn clone(&self) -> Self {
        Self {
            share: self.share.clone(),
            connection: self.connection.clone(),
            stream: self.stream,
        }
    }
}

/// Release the queue as soon as the last possible recipient is gone.
impl<S: DatagramConnection> Drop for DatagramReceiver<S> {
    fn drop(&mut self) {
        if self.share.release_last() {
            crate::connection::forget_if_done(&self.connection, self.stream);
        }
    }
}

impl<S: DatagramConnection> DatagramReceiver<S> {
    /// Stop accepting new datagrams, allowing all receivers to drain those
    /// that are already queued. The operation applies to all copies
    /// and does not stop either the HTTP stream or datagram sending.
    /// Pending datagrams must still be released by the handshake.
    ///
    /// # Errors
    ///
    /// [`crate::DatagramUseError`] if datagram support was not declared.
    pub fn stop_receiving(&self) -> Result<(), crate::DatagramUseError> {
        self.stop(false)
    }

    /// Stop receiving and discard the remaining queued datagrams for
    /// all copies. This also works after [`stop_receiving`](Self::stop_receiving).
    ///
    /// # Errors
    ///
    /// [`crate::DatagramUseError`] if datagram support was not declared.
    pub fn drain(&self) -> Result<(), crate::DatagramUseError> {
        self.stop(true)
    }

    fn stop(&self, discard: bool) -> Result<(), crate::DatagramUseError> {
        let stream = self.stream;
        lend_datagrams(&self.connection, |loan| match loan {
            ConnectionLoan::Live(list_pat![datagrams, _, _]) => {
                datagrams.stop_receiving(stream, discard)
            }
            ConnectionLoan::Ended(ended) => {
                ended.kept.require_declared(stream)?;
                if discard {
                    ended.kept.discard(stream);
                }
                Ok(())
            }
        })
    }

    /// The payload of the next HTTP datagram of the stream: the datagram
    /// after its Quarter Stream ID. `None` once the
    /// receiving side of the stream is closed and the queue is empty, or the
    /// connection ended and the queue is empty.
    ///
    /// The future is cancel safe: one dropped before it completed takes no
    /// datagram.
    ///
    /// # Errors
    ///
    /// [`DatagramUseError`](crate::DatagramUseError) if neither end has
    /// declared support or the request explicitly declined datagrams.
    pub fn receive(
        &self,
    ) -> impl Future<Output = Result<Option<Bytes>, crate::DatagramUseError>> + '_ {
        poll_fn(move |cx| {
            let stream = self.stream;
            lend_datagrams(&self.connection, |loan| match loan {
                ConnectionLoan::Live(list_pat![datagrams, _, _]) => {
                    datagrams.require_declared(stream)?;
                    datagrams
                        .poll_receive(stream, cx.waker())
                        .map(|received| Ok(received.map(|datagram| datagram.value)))
                }
                ConnectionLoan::Ended(ended) => {
                    ended.kept.require_declared(stream)?;
                    ended
                        .kept
                        .poll_receive(stream)
                        .map(|received| Ok(received.map(|datagram| datagram.value)))
                }
            })
        })
    }
}
