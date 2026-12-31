//! For a protocol part that takes over the datagrams of a request, such as
//! WebTransport: its own state and the datagrams of the request are lent in one
//! operation of the connection, so that nothing comes between a check of one
//! and a change of the other. Not stable.
use core::task::{Context, Poll, Waker};

use bytes::{Bytes, BytesMut};
use hatate_connection::{
    ConnectionChoices, ConnectionComposition, ConnectionEnded, ConnectionLoan, KeptOutside,
    LayerOf,
    driver_declarations::{LocalSide, PeerSide},
    quic::{DatagramLayer, SendDatagramError, StreamId},
};
use hatate_wire_datagram::{Datagram, H3Datagram, write_datagram};
use nitori_driver::{
    call::RootOf,
    driver::{ExternalAuthority, Lend},
    need::{Mut, Ref},
    nitori_hetero::{List, list, list_pat},
};
use nitori_io::Value;

use crate::{
    NoDatagramSemanticsError,
    connection::{DatagramConnection, MetadataOf, quarter_stream_id},
    receive::{DatagramReceive, DatagramReceiver},
    send::{DatagramSend, DatagramSender, SendHttpDatagramError},
    store::WaiterKey,
    streams::{DatagramAuthority, StreamDatagrams, StreamDatagramsRemains},
};

/// What the driver lends a protocol whose state is `C`, together. Not stable.
#[doc(hidden)]
pub type ProtocolNeeds<T, C> = List![
    Mut<C>,
    Mut<StreamDatagrams<LayerOf<<T as ConnectionComposition>::Choices>>>,
    Ref<PeerSide<T>>,
    Ref<LocalSide>
];

/// The state of a protocol and the datagrams of a request, borrowed together.
/// Not stable.
#[doc(hidden)]
pub struct ProtocolLoan<'a, T: ConnectionComposition, C>
where
    LayerOf<T::Choices>: DatagramLayer,
{
    /// The state of the protocol.
    pub owner: &'a mut C,
    /// The datagrams of the request.
    pub datagrams: ProtocolDatagrams<'a, LayerOf<T::Choices>>,
    /// The settings of the peer.
    pub peer: &'a PeerSide<T>,
    /// What this endpoint sent.
    pub local: &'a LocalSide,
}

/// The datagrams of one request, for a protocol. Not stable.
#[doc(hidden)]
pub struct ProtocolDatagrams<'a, Y: DatagramLayer> {
    stream: StreamId,
    queues: &'a mut StreamDatagrams<Y>,
}

/// Whether a protocol can take over the datagrams of a request. Not stable.
#[doc(hidden)]
#[derive(Debug, PartialEq, Eq)]
pub enum Takeover {
    /// It can: nothing was done with them.
    Available,
    /// The request has no datagram semantics.
    WithoutSemantics(NoDatagramSemanticsError),
    /// The application already used them, or stopped them.
    AlreadyOpen,
}

impl<Y: DatagramLayer> StreamDatagrams<Y> {
    /// Those of the request on `stream`, for what a protocol is told of it.
    /// Not stable.
    #[doc(hidden)]
    pub const fn request(&mut self, stream: StreamId) -> ProtocolDatagrams<'_, Y> {
        ProtocolDatagrams {
            stream,
            queues: self,
        }
    }
}

impl<Y: DatagramLayer> ProtocolDatagrams<'_, Y> {
    /// Whether the protocol can take them over.
    pub fn takeover(&self) -> Takeover {
        let store = self.queues.store();
        match store.check_semantics(self.stream) {
            Err(error) => Takeover::WithoutSemantics(error),
            Ok(()) if store.is_open(self.stream) => Takeover::AlreadyOpen,
            Ok(()) => Takeover::Available,
        }
    }

    /// Takes them over, when that is [`Available`](Takeover::Available): the
    /// protocol answers for the request from now on, and no other can.
    pub fn take_over(&mut self) {
        // A request without datagram semantics stays as it is.
        let _ = self.queues.with_store(|store, _| store.open(self.stream));
    }

    /// Ends datagrams in both directions, and drops those that wait if
    /// `drain`. The stream goes on, and a request without datagram semantics
    /// stays as it is.
    pub fn close_datagrams_for_protocol(&mut self, drain: bool) {
        let _ = self
            .queues
            .with_store(|store, effects| store.close(self.stream, drain, effects));
    }

    /// Wakes the receivers, when the protocol delivers datagrams from now on
    /// or is never going to.
    pub fn wake_receivers(&mut self) {
        self.queues
            .with_store(|store, effects| store.wake_receivers(self.stream, effects));
    }

    /// Whether this endpoint sends SETTINGS_H3_DATAGRAM with the value 1.
    pub fn sent_h3_datagram(&self) -> bool {
        self.queues.sent_h3_datagram()
    }

    /// Hands `payload` to the layer as a datagram of the request, on a
    /// connection that lives and has the settings `peer` and `local`. Without
    /// a payload, only reports what no later datagram can get past.
    ///
    /// A protocol checks its own state first, in the operation that lends it
    /// this, and does not call this when the state is against it. The payload
    /// is copied: the caller drops it once nothing borrows the connection, for
    /// what owns it may use the connection then.
    ///
    /// # Errors
    ///
    /// The first in [`SendHttpDatagramError`] that holds, besides that the
    /// connection ended. What the layer took, or refused for its size or for
    /// want of room, is a use of the datagrams.
    pub fn send_datagram<T>(
        &mut self,
        peer: &PeerSide<T>,
        local: &LocalSide,
        payload: Option<&[u8]>,
    ) -> Result<(), SendHttpDatagramError<Y::Error>>
    where
        T: ConnectionComposition<Choices: ConnectionChoices<Layer = Y>>,
    {
        self.queues.store().check_semantics(self.stream)?;
        // An endpoint sends HTTP datagrams only once it has both sent and
        // received the setting with the value 1 ([RFC 9297 §2.1.1]).
        //
        // [RFC 9297 §2.1.1]: https://www.rfc-editor.org/rfc/rfc9297.html#section-2.1.1
        match peer.settings().filter(|_| local.settings_sent()) {
            Some(settings) => {
                let peer_sent = settings
                    .find::<H3Datagram>()
                    .is_some_and(|setting| setting.enabled());
                if !(self.queues.sent_h3_datagram() && peer_sent) {
                    return Err(SendHttpDatagramError::NotNegotiated);
                }
            }
            // The settings may still come.
            None if payload.is_none() => {}
            None => return Err(SendHttpDatagramError::SettingsPending),
        }
        if !self.queues.store().send_side_open(self.stream) {
            return Err(SendHttpDatagramError::SendSideClosed);
        }
        let Some(payload) = payload else {
            return Ok(());
        };
        // It has a record, so it is a request stream.
        let id = quarter_stream_id(self.stream);
        let prefix = id.encoded_len();
        let mut datagram = BytesMut::with_capacity(prefix.saturating_add(payload.len()));
        write_datagram(&mut datagram, Datagram::new(id, payload));
        let sent = self.queues.layer().send_datagram(datagram.freeze());
        if !matches!(
            sent,
            Err(SendDatagramError::LayerEnded { .. } | SendDatagramError::NotSupportedByPeer)
        ) {
            self.queues.with_store(|store, _| store.open(self.stream))?;
        }
        sent.map_err(|source| match source {
            SendDatagramError::TooLarge { limit } => SendHttpDatagramError::TooLarge {
                limit: limit.saturating_sub(prefix),
            },
            source => SendHttpDatagramError::Layer { source },
        })
    }

    /// The next datagram for the receiver that keeps `waiter`. Without
    /// `deliver` those that wait stay.
    pub(crate) fn poll_receive(
        &mut self,
        waiter: &mut Option<WaiterKey>,
        waker: &Waker,
        deliver: bool,
    ) -> Poll<Option<Value<Bytes, Y::DatagramMetadata>>> {
        self.queues.with_store(|store, effects| {
            store
                .poll_receive(self.stream, waiter, waker, deliver, effects)
                .map(|next| next.unwrap_or(None))
        })
    }
}

macro_rules! lends_to_protocol {
    ($component:ident) => {
        impl<S: DatagramConnection> $component<S> {
            /// Lends the state `C` of a protocol together with the datagrams
            /// of the request, or what the protocol left as `K` once the
            /// connection ended. This itself is not a use of the datagrams.
            /// Not stable.
            #[doc(hidden)]
            pub fn with_protocol<C, K, Out>(
                &self,
                proof: C::Authority,
                kept: K::Authority,
                op: impl for<'a> FnOnce(
                    Result<ProtocolLoan<'a, S::Composition, C>, ConnectionEnded<&'a mut K>>,
                ) -> Out,
            ) -> Out
            where
                C: ExternalAuthority + 'static,
                K: KeptOutside<S::Composition>,
                <S::Composition as ConnectionComposition>::Driver: Lend<
                        RootOf<<S::Composition as ConnectionComposition>::Driver>,
                        ProtocolNeeds<S::Composition, C>,
                    >,
            {
                let stream = self.stream();
                self.connection
                    .lend_connection_with::<ProtocolNeeds<S::Composition, C>, K, _>(
                        list![proof, DatagramAuthority::grant(), (), ()],
                        kept,
                        |loan| match loan {
                            ConnectionLoan::Live(list_pat![owner, datagrams, peer, local]) => {
                                op(Ok(ProtocolLoan {
                                    owner,
                                    datagrams: datagrams.request(stream),
                                    peer,
                                    local,
                                }))
                            }
                            ConnectionLoan::Ended(ended) => op(Err(ended)),
                        },
                    )
            }
        }
    };
}
lends_to_protocol!(DatagramReceive);
lends_to_protocol!(DatagramReceiver);
lends_to_protocol!(DatagramSend);
lends_to_protocol!(DatagramSender);

impl<S: DatagramConnection> DatagramReceiver<S> {
    /// The next datagram, while `deliver` says that the protocol gives them
    /// out. It is asked in the same operation that takes the datagram. While
    /// it says no, the datagrams that wait stay, and the task is woken by
    /// [`ProtocolDatagrams::wake_receivers`]. `None` is given once datagrams
    /// were closed or stopped and none waits. Once the connection ended,
    /// `deliver` is not asked, and what waits is given out. Not stable.
    #[doc(hidden)]
    pub fn poll_receive_for_protocol<C>(
        &mut self,
        cx: &mut Context<'_>,
        proof: C::Authority,
        deliver: impl FnOnce(&C, StreamId) -> bool,
    ) -> Poll<Option<Value<Bytes, MetadataOf<S>>>>
    where
        C: ExternalAuthority + 'static,
        <S::Composition as ConnectionComposition>::Driver: Lend<
                RootOf<<S::Composition as ConnectionComposition>::Driver>,
                ProtocolNeeds<S::Composition, C>,
            >,
    {
        let stream = self.stream();
        let Self {
            connection, waiter, ..
        } = self;
        connection.lend_connection_with::<
            ProtocolNeeds<S::Composition, C>,
            StreamDatagramsRemains<LayerOf<S::Choices>>,
            _,
        >(
            list![proof, DatagramAuthority::grant(), (), ()],
            DatagramAuthority::grant(),
            |loan| match loan {
                ConnectionLoan::Live(list_pat![owner, datagrams, _, _]) => {
                    let deliver = deliver(owner, stream);
                    datagrams
                        .request(stream)
                        .poll_receive(waiter, cx.waker(), deliver)
                }
                ConnectionLoan::Ended(ended) => ended.kept.with_store(|store, effects| {
                    store
                        .poll_receive(stream, waiter, cx.waker(), true, effects)
                        .map(|next| next.unwrap_or(None))
                }),
            },
        )
    }
}

/// Validate the protocol part's authority for a combined datagram loan.
#[doc(hidden)]
pub fn protocol_proof<T: ConnectionComposition, C: ExternalAuthority + 'static>(
    proof: C::Authority,
) -> nitori_driver::driver::AuthorizedProof<ProtocolNeeds<T, C>>
where
    LayerOf<T::Choices>: DatagramLayer,
{
    nitori_driver::driver::AuthorizedProof::new(list![proof, DatagramAuthority::grant(), (), ()])
}
