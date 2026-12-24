//! Sending the HTTP datagrams of a request stream ([`DatagramSender`]), and
//! why one could not be sent ([`SendHttpDatagramError`]).
use bytes::{Bytes, BytesMut};
use hatate_connection::{
    ConnectionHandle, ConnectionLoan, LayerOf, RequestStreamRole, RequestStreamWriter,
    error::ConnectionEndedError,
    protocol::StreamSide,
    quic::{DatagramFrameLimits, DatagramLayer as _, QuicLayer, SendDatagramError, StreamId},
};
use hatate_wire_datagram::{Datagram, QuarterStreamId, write_datagram};
use nitori_driver::nitori_hetero::list_pat;
use nitori_sync::IsExclusive;
use sakuya_var_int::VarIntField;
use snafu::{ResultExt as _, Snafu};

use crate::{
    DatagramParts, SplitDatagramsError,
    connection::{DatagramConnection, NoDatagramSemanticsError, lend_datagrams},
    ownership::{Acquisition, Share},
};

/// Takes the sender of HTTP datagrams of a request stream from its writer.
pub trait DatagramSendExt<S: DatagramConnection> {
    /// Takes a shared sender without declaring datagram semantics.
    ///
    /// # Errors
    ///
    /// [`NoDatagramSemanticsError`] if the request explicitly declined
    /// HTTP datagrams.
    fn datagram_sender(&self) -> Result<DatagramSender<S>, NoDatagramSemanticsError>;

    /// Separates this writer and its datagrams. Keeps the current decision
    /// and all existing copies.
    ///
    /// # Errors
    ///
    /// [`SplitDatagramsError`] returns the original writer if the request
    /// explicitly declined HTTP datagrams.
    fn split_datagrams(
        self,
    ) -> Result<DatagramParts<Self, DatagramSender<S>>, SplitDatagramsError<Self>>
    where
        Self: Sized;
}

impl<S: DatagramConnection, R: RequestStreamRole> DatagramSendExt<S> for RequestStreamWriter<S, R> {
    fn datagram_sender(&self) -> Result<DatagramSender<S>, NoDatagramSemanticsError> {
        DatagramSender::acquire(self, Acquisition::Copy)
    }

    fn split_datagrams(
        self,
    ) -> Result<DatagramParts<Self, DatagramSender<S>>, SplitDatagramsError<Self>> {
        match DatagramSender::acquire(&self, Acquisition::Split) {
            Ok(sender) => Ok(DatagramParts::new(self, sender.share.origin(), sender)),
            Err(source) => Err(SplitDatagramsError { end: self, source }),
        }
    }
}

impl<S: DatagramConnection> IsExclusive for DatagramSender<S> {
    fn is_exclusive(&self) -> bool {
        self.share.is_exclusive()
    }
}

impl<S: DatagramConnection> DatagramSender<S> {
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
        writer: &RequestStreamWriter<S, impl RequestStreamRole>,
        how: Acquisition,
    ) -> Result<Self, NoDatagramSemanticsError> {
        let connection = writer.connection_handle();
        let stream = writer.id();
        let share = lend_datagrams(connection, |loan| -> Result<_, NoDatagramSemanticsError> {
            let attached = match loan {
                ConnectionLoan::Live(list_pat![datagrams, _, _]) => {
                    datagrams.acquire(stream, || {
                        writer.request_abort_handle::<crate::StreamDatagramsRemains<LayerOf<S::Choices>>>(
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
            Ok(Share::acquire(attached, StreamSide::Send, how))
        })?;
        Ok(DatagramSender {
            share,
            connection: connection.clone(),
            stream,
            quarter_stream_id: VarIntField::shortest(
                QuarterStreamId::of_stream_id(stream.get())
                    // invariant: a request stream is a client-initiated
                    // bidirectional stream, whose ID is four times a
                    // Quarter Stream ID.
                    .expect("a request stream has a Quarter Stream ID"),
            ),
        })
    }
}

/// The sender of the HTTP datagrams of a request stream ([RFC 9297 §2.1]):
/// each is handed to the layer whole, without waiting.
///
/// It is cloned to send from more than one task; a clone sends for the same
/// stream. It sends while the sending side of the stream is open. Whoever
/// holds the sending end closes it, the writer or the application that took
/// the stream from it, by finishing, resetting or dropping it, and so does an
/// abort ([`SendHttpDatagramError::SendSideClosed`]).
///
/// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
pub struct DatagramSender<S: DatagramConnection> {
    pub(crate) share: Share,
    connection: ConnectionHandle<S>,
    stream: StreamId,
    /// The Quarter Stream ID of the stream, in its shortest encoding, which
    /// begins each datagram.
    quarter_stream_id: VarIntField<QuarterStreamId>,
}

impl<S: DatagramConnection> Drop for DatagramSender<S> {
    fn drop(&mut self) {
        if self.share.release_last() {
            crate::connection::forget_if_done(&self.connection, self.stream);
        }
    }
}

impl<S: DatagramConnection> Clone for DatagramSender<S> {
    fn clone(&self) -> Self {
        Self {
            share: self.share.clone(),
            connection: self.connection.clone(),
            stream: self.stream,
            quarter_stream_id: self.quarter_stream_id,
        }
    }
}

impl<S: DatagramConnection> DatagramSender<S> {
    /// Hands an HTTP datagram carrying `payload` to the layer, without
    /// waiting: the Quarter Stream ID of the stream, then the payload
    /// ([RFC 9297 §2.1]).
    ///
    /// `Ok` says only that the layer took it: a datagram may be dropped on
    /// the way ([RFC 9221 §5.4]).
    ///
    /// The layer receives the datagram in the same connection operation
    /// that checks the sending side. Closing a session cannot intervene
    /// between that check and the handoff. A payload owner is released
    /// outside the operation.
    ///
    /// # Errors
    ///
    /// [`SendHttpDatagramError`], checked in the order of its variants: the
    /// connection ended, the application has not declared support,
    /// this endpoint's SETTINGS have not been sent or the
    /// peer's have not arrived, the two endpoints did not both enable HTTP
    /// datagrams, the sending side of the stream is closed, the payload is
    /// larger than the peer takes ([`limits`](Self::limits)), or the layer
    /// did not take it. A peer that takes no datagram at all is the layer's
    /// failure ([`SendDatagramError::NotSupportedByPeer`]), and so is a layer
    /// that ended ([`SendDatagramError::LayerEnded`]), whatever the size of
    /// the payload.
    ///
    /// [RFC 9221 §5.4]: https://www.rfc-editor.org/rfc/rfc9221.html#section-5.4
    /// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
    pub fn send(
        &self,
        payload: Bytes,
    ) -> Result<(), SendHttpDatagramError<<LayerOf<S::Choices> as QuicLayer>::Error>> {
        let stream = self.stream;
        lend_datagrams(&self.connection, |loan| match loan {
            ConnectionLoan::Ended(ended) => Err(ConnectionEndedError { end: ended.end }.into()),
            ConnectionLoan::Live(list_pat![datagrams, peer, local]) => {
                datagrams.require_declared(stream)?;
                // [RFC 9297 §2.1.1]: an endpoint sends HTTP datagrams only once
                // it has both sent and received the setting with the value 1.
                //
                // [RFC 9297 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1
                let Some(peer) = peer.settings().filter(|_| local.settings_sent()) else {
                    return Err(SendHttpDatagramError::SettingsPending);
                };
                let peer_sent = peer
                    .find::<hatate_wire_datagram::H3Datagram>()
                    .is_some_and(|setting| setting.enabled());
                if !(datagrams.sent_h3_datagram() && peer_sent) {
                    return Err(SendHttpDatagramError::NotNegotiated);
                }
                if !datagrams.send_side_open(stream) {
                    return Err(SendHttpDatagramError::SendSideClosed);
                }
                // Keep the check and the handoff in the same operation.
                // Borrow the bytes so an application-supplied payload owner
                // is released only once we have returned the connection.
                self.submit(datagrams.layer(), &payload)
            }
        })
    }

    fn submit(
        &self,
        layer: &LayerOf<S::Choices>,
        payload: &[u8],
    ) -> Result<(), SendHttpDatagramError<<LayerOf<S::Choices> as QuicLayer>::Error>> {
        let limits =
            layer
                .datagram_frame_limits()
                .map_err(|error| SendHttpDatagramError::Layer {
                    source: SendDatagramError::LayerEnded { error },
                })?;
        let Some(DatagramFrameLimits { peer, .. }) = limits else {
            // No datagram is taken, whatever its size: the layer's own
            // failure, reported as it does ([RFC 9221 §3]).
            //
            // [RFC 9221 §3]: https://www.rfc-editor.org/rfc/rfc9221.html#section-3
            return Err(SendHttpDatagramError::Layer {
                source: SendDatagramError::NotSupportedByPeer,
            });
        };
        let prefix = self.quarter_stream_id.encoded_len();
        let Some(len) = prefix.checked_add(payload.len()).filter(|&len| len <= peer) else {
            return Err(SendHttpDatagramError::TooLarge {
                limit: peer.saturating_sub(prefix),
            });
        };
        let mut datagram = BytesMut::with_capacity(len);
        write_datagram(
            &mut datagram,
            Datagram::new(self.quarter_stream_id, payload),
        );
        layer
            .send_datagram(datagram.freeze())
            .context(send_http_datagram_error::LayerSnafu)
    }

    /// How large the payload of an HTTP datagram of this stream may be: the
    /// limits of the layer ([`DatagramFrameLimits`]), less the Quarter Stream
    /// ID that begins each datagram, or `None` if the peer takes no
    /// datagrams. The layer is asked each time: what it says can still grow
    /// during 0-RTT ([`datagram_frame_limits`]).
    ///
    /// [`datagram_frame_limits`]: hatate_connection::quic::DatagramLayer::datagram_frame_limits
    ///
    /// # Errors
    ///
    /// [`DatagramLimitsError`]: the connection or its layer has ended.
    #[expect(
        clippy::type_complexity,
        reason = "the limits, if any, and the failure on the layer"
    )]
    pub fn limits(
        &self,
    ) -> Result<
        Option<DatagramLimits>,
        DatagramLimitsError<<LayerOf<S::Choices> as QuicLayer>::Error>,
    > {
        let limits = lend_datagrams(&self.connection, |loan| match loan {
            ConnectionLoan::Ended(ended) => Err(ConnectionEndedError { end: ended.end }.into()),
            ConnectionLoan::Live(list_pat![datagrams, _, _]) => datagrams
                .layer()
                .datagram_frame_limits()
                .map_err(|error| DatagramLimitsError::LayerEnded { error }),
        })?;
        let prefix = self.quarter_stream_id.encoded_len();
        Ok(
            limits.map(|DatagramFrameLimits { guaranteed, peer }| DatagramLimits {
                guaranteed: guaranteed.saturating_sub(prefix),
                peer: peer.saturating_sub(prefix),
            }),
        )
    }
}

/// How large the payload of an HTTP datagram of a request stream may be, in
/// bytes ([`DatagramSender::limits`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DatagramLimits {
    /// What fits every path in use, as
    /// [`DatagramFrameLimits::guaranteed`] says. Never above
    /// [`peer`](Self::peer).
    pub guaranteed: usize,
    /// What the peer takes: a larger payload is not sent
    /// ([`SendHttpDatagramError::TooLarge`]). 0 when it takes nothing beyond
    /// this Quarter Stream ID, or not even that, and then no payload is sent.
    pub peer: usize,
}

/// Why [`DatagramSender::limits`] cannot tell the limits. `E` is the layer's
/// [`Error`](QuicLayer::Error).
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum DatagramLimitsError<E> {
    /// The connection has ended.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
    /// The layer has ended, and the connection is about to.
    #[snafu(display("the layer has ended"))]
    LayerEnded {
        /// Why the layer ended, as its other operations report it.
        error: E,
    },
}

/// Why [`DatagramSender::send`] did not send an HTTP datagram. `E` is the
/// layer's [`Error`](QuicLayer::Error).
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum SendHttpDatagramError<E> {
    /// The connection has ended.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
    /// This request does not have a positive declaration.
    #[snafu(transparent)]
    Declaration {
        /// The request's current decision.
        source: crate::DatagramUseError,
    },
    /// This endpoint's SETTINGS have not been sent, or the peer's have not
    /// arrived: HTTP datagrams are sent only once the setting was both sent
    /// and received ([RFC 9297 §2.1.1]).
    ///
    /// [RFC 9297 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1
    #[snafu(display("the settings have not been both sent and received"))]
    SettingsPending,
    /// This endpoint or the peer did not send SETTINGS_H3_DATAGRAM with the
    /// value 1, so neither may send HTTP datagrams ([RFC 9297 §2.1.1]).
    ///
    /// [RFC 9297 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1
    #[snafu(display("the endpoints did not both enable HTTP datagrams"))]
    NotNegotiated,
    /// The sending side of the request stream is closed: its sending end was
    /// finished, reset or dropped, or the stream was aborted. An HTTP datagram
    /// is sent only while it is open ([RFC 9297 §2.1]).
    ///
    /// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
    #[snafu(display("the sending side of the request stream is closed"))]
    SendSideClosed,
    /// The payload is larger than the peer takes
    /// ([`DatagramLimits::peer`]), with the Quarter Stream ID before it.
    /// A peer that takes no datagram at all is reported by the layer
    /// ([`Layer`](Self::Layer)).
    #[snafu(display("an HTTP datagram payload larger than the {limit} bytes the peer takes"))]
    TooLarge {
        /// The largest payload the peer takes, in bytes.
        limit: usize,
    },
    /// The layer did not take the datagram.
    #[snafu(display("the layer did not take the HTTP datagram"))]
    Layer {
        /// Why.
        source: SendDatagramError<E>,
    },
}
