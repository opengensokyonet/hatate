//! The component of a sending end that sends datagrams, and its copies.
use core::{
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use hatate_connection::{
    ConnectionHandle, ConnectionLoan,
    driver_declarations::{ConnectionIdentity, Steps},
    error::ConnectionEndedError,
    protocol::{
        StreamSide,
        stream_ends::{StreamEndPart, finish_part},
    },
    quic::{DatagramFrameLimits, DatagramLayer as _, SendDatagramError, StreamId},
};
use hatate_wire_datagram::QuarterStreamId;
use nitori_call::{BorrowedReceiver, family_receiver};
use nitori_driver::nitori_hetero::list_pat;
use nitori_io::{SendItem, Value};
use nitori_sync::IsExclusive;
use sakuya_var_int::VarIntField;
use snafu::Snafu;

use crate::{
    NoDatagramSemanticsError,
    connection::{
        DatagramConnection, LayerErrorOf, lend_datagrams, let_go, quarter_stream_id, stream_of,
        with_store,
    },
    control::DatagramLimitsAccess,
    driver::with_store_of,
    share::{CopyShare, Share},
};

/// Sends HTTP datagrams on a request stream ([RFC 9297 §2.1]), each handed to
/// the layer whole, without waiting. It is the component of the sending end of
/// the stream.
///
/// A [`SendItem`] fails for the first reason in [`SendHttpDatagramError`] that
/// holds, and leaves the payload with the caller. The sending side of the
/// stream is checked and the datagram handed over in one operation of the
/// connection, so nothing can close the stream in between. Success says only
/// that the layer took the datagram, which may be lost on the way
/// ([RFC 9221 §5.4]).
///
/// A datagram that the layer took is a use of the datagrams, and so is one that
/// was too large or for which there was no room: the connection no longer
/// answers for a request without datagram semantics ([RFC 9297 §2]), and no
/// other protocol can take the datagrams over. The application may send before
/// the head of the request is known, and then takes it on itself that the
/// request has datagram semantics.
///
/// [RFC 9221 §5.4]: https://www.rfc-editor.org/rfc/rfc9221.html#section-5.4
/// [RFC 9297 §2]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2
/// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
///
/// Only the component's destructor can surrender its share.
///
/// ```compile_fail,E0061
/// use hatate_connection::protocol::stream_ends::StreamEndPart;
/// use hatate_connection_datagram::{DatagramConnection, DatagramSend};
/// fn settle<S: DatagramConnection>(part: &mut DatagramSend<S>) {
///     StreamEndPart::<S>::needs_driver(part);
/// }
/// ```
///
/// ```compile_fail,E0451
/// use hatate_connection::protocol::stream_ends::{StreamEndPart, finish_part};
/// use hatate_connection_datagram::{DatagramConnection, DatagramSend};
/// type Key<S> = <DatagramSend<S> as StreamEndPart<S>>::DropKey;
/// fn release<S: DatagramConnection>(part: &mut DatagramSend<S>) {
///     finish_part::<S, _>(part, Key::<S> { 0: () });
/// }
/// ```
///
/// The default key cannot release a borrowed component either.
///
/// ```compile_fail,E0308
/// use hatate_connection::protocol::stream_ends::finish_part;
/// use hatate_connection_datagram::{DatagramConnection, DatagramSend};
/// fn release<S: DatagramConnection>(part: &mut DatagramSend<S>) {
///     finish_part::<S, _>(part, ());
/// }
/// ```
#[must_use = "dropping this handle releases its datagram endpoint"]
pub struct DatagramSend<S: DatagramConnection> {
    pub(crate) connection: ConnectionHandle<S>,
    identity: ConnectionIdentity,
    quarter_stream_id: VarIntField<QuarterStreamId>,
    share: Share,
}

/// A copy of [`DatagramSend`], to send from another task. It sends while the
/// sending side of the stream is open, whoever holds that.
#[must_use = "dropping this handle releases its datagram endpoint"]
pub struct DatagramSender<S: DatagramConnection> {
    pub(crate) connection: ConnectionHandle<S>,
    quarter_stream_id: VarIntField<QuarterStreamId>,
    share: CopyShare,
}

impl<S: DatagramConnection> DatagramSend<S> {
    /// The component of the request stream `stream` of the `connection`,
    /// which is that of `identity`.
    pub(crate) fn new(
        connection: ConnectionHandle<S>,
        identity: ConnectionIdentity,
        stream: StreamId,
    ) -> Self {
        Self {
            connection,
            identity,
            quarter_stream_id: quarter_stream_id(stream),
            share: Share::Sole,
        }
    }

    pub(crate) const fn stream(&self) -> StreamId {
        stream_of(self.quarter_stream_id)
    }

    /// Shares the ability to send on this request.
    pub fn share_sender(&mut self) -> DatagramSender<S> {
        DatagramSender {
            connection: self.connection.clone(),
            quarter_stream_id: self.quarter_stream_id,
            share: self.share.copy(),
        }
    }
}

impl<S: DatagramConnection> DatagramSender<S> {
    pub(crate) const fn stream(&self) -> StreamId {
        stream_of(self.quarter_stream_id)
    }
}

impl<S: DatagramConnection> Clone for DatagramSender<S> {
    fn clone(&self) -> Self {
        Self {
            connection: self.connection.clone(),
            quarter_stream_id: self.quarter_stream_id,
            share: self.share.clone(),
        }
    }
}

impl<S: DatagramConnection> Drop for DatagramSender<S> {
    fn drop(&mut self) {
        if self.share.release() {
            let stream = self.stream();
            with_store(&self.connection, |store, effects| {
                let_go(store, effects, stream, StreamSide::Send, true, None);
            });
        }
    }
}

/// Only this module can initiate standalone cleanup.
pub struct DatagramDrop(());

impl<S: DatagramConnection> Drop for DatagramSend<S> {
    fn drop(&mut self) {
        finish_part(self, DatagramDrop(()));
    }
}

impl<S: DatagramConnection> StreamEndPart<S> for DatagramSend<S> {
    type Part = crate::Part;
    type DropKey = DatagramDrop;
    type LocalDrop = ();

    fn connection(&self) -> &ConnectionHandle<S> {
        &self.connection
    }
    fn stream_id(&self) -> StreamId {
        self.stream()
    }
    fn connection_identity(&self) -> Option<ConnectionIdentity> {
        Some(self.identity)
    }
    fn is_exclusive(&self) -> bool {
        self.share.is_exclusive()
    }
    fn needs_driver(
        &mut self,
        _: hatate_connection::protocol::stream_ends::Dropping<Self>,
    ) -> bool {
        self.share.settle();
        matches!(self.share, Share::Sole)
    }
    fn prepare_in_driver(
        &mut self,
        _: hatate_connection::protocol::stream_ends::Dropping<Self>,
        driver: Option<&mut hatate_connection::ConnectionOp<'_, S::Composition>>,
        (): &mut (),
    ) {
        if self.share.release()
            && let Some(driver) = driver
        {
            let stream = self.stream();
            with_store_of::<S>(driver, |store, effects| {
                let_go(store, effects, stream, StreamSide::Send, true, None);
            });
        }
    }
    fn finish_outside_driver((): (), _: &mut Steps) {}
}

/// Hands `payload` to the layer as a datagram of `stream`, as
/// [`ProtocolDatagrams::send_datagram`](crate::protocol::ProtocolDatagrams::send_datagram)
/// does.
fn send<S: DatagramConnection>(
    connection: &ConnectionHandle<S>,
    stream: StreamId,
    payload: Option<&[u8]>,
) -> Result<(), SendHttpDatagramError<LayerErrorOf<S>>> {
    lend_datagrams(connection, |loan| match loan {
        ConnectionLoan::Live(list_pat![datagrams, peer, local]) => datagrams
            .request(stream)
            .send_datagram(peer, local, payload),
        ConnectionLoan::Ended(ended) => Err(ConnectionEndedError { end: ended.end }.into()),
    })
}

macro_rules! sends {
    ($sender:ident) => {
        /// Nothing of it is pinned structurally.
        impl<S: DatagramConnection> Unpin for $sender<S> {}

        family_receiver!(impl [S: DatagramConnection] for $sender<S>);

        impl<S: DatagramConnection> SendItem<Bytes, ()> for $sender<S> {
            type Report = ();
            type Error = SendHttpDatagramError<LayerErrorOf<S>>;

            fn poll_send_item<'v>(
                host: Pin<&mut BorrowedReceiver<'v, Self>>,
                _: &mut Context<'_>,
                value: &mut Option<Value<Bytes, &()>>,
            ) -> Poll<Result<Option<()>, Self::Error>>
            where
                Self: 'v,
            {
                let this = host.get_pin_mut().get_mut();
                let payload = value.as_ref().map(|item| &item.value[..]);
                send(&this.connection, this.stream(), payload)?;
                // What owns the payload may use the connection as it is
                // dropped, and nothing borrows that here.
                Poll::Ready(Ok(value.take().map(|_| ())))
            }
        }

        impl<S: DatagramConnection> IsExclusive for $sender<S> {
            fn is_exclusive(&self) -> bool {
                self.share.is_exclusive()
            }
        }

        impl<S: DatagramConnection> DatagramLimitsAccess for $sender<S> {
            type Error = DatagramLimitsError<LayerErrorOf<S>>;

            fn limits(&self) -> Result<Option<DatagramLimits>, Self::Error> {
                let limits = lend_datagrams(&self.connection, |loan| match loan {
                    ConnectionLoan::Ended(ended) => {
                        Err(ConnectionEndedError { end: ended.end }.into())
                    }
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
    };
}
sends!(DatagramSend);
sends!(DatagramSender);

/// How large the payload of an HTTP datagram of a request stream may be, in
/// bytes ([`DatagramLimitsAccess::limits`]).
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

/// Why [`DatagramLimitsAccess::limits`] cannot tell the limits. `E` is the
/// layer's [`Error`](hatate_connection::quic::QuicLayer::Error).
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

/// Why an HTTP datagram was not sent. `E` is the layer's
/// [`Error`](hatate_connection::quic::QuicLayer::Error).
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum SendHttpDatagramError<E> {
    /// The connection has ended.
    #[snafu(transparent)]
    ConnectionEnded {
        /// That it ended, and how.
        source: ConnectionEndedError,
    },
    /// The request has no datagram semantics.
    #[snafu(transparent)]
    WithoutSemantics {
        /// That it has none.
        source: NoDatagramSemanticsError,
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
    /// The sending side of the request stream is closed, or datagrams were
    /// closed on it. An HTTP datagram is sent only while it is open
    /// ([RFC 9297 §2.1]).
    ///
    /// [RFC 9297 §2.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1
    #[snafu(display("the request stream takes no more datagrams to send"))]
    SendSideClosed,
    /// The payload is larger than the peer takes ([`DatagramLimits::peer`]),
    /// with the Quarter Stream ID before it. A peer that takes no datagram at
    /// all is reported by the layer ([`Layer`](Self::Layer)).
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
