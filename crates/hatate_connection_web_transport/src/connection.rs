//! What the sessions of the application reach of their connection
//! ([`WebTransportConnection`]): the session kept on the connection node, on its
//! own, or together with the datagrams of its request.
use hatate_connection::{
    ConnectionChoices, ConnectionComposition, ConnectionHandle, ConnectionLoan, Http, LayerOf,
    StreamShareOf,
    protocol::{FindPartKept, stream_ends::FindPartEnd},
    quic::WtLayer,
};
use hatate_connection_datagram::{DatagramConnection, Part as DatagramPart, ProtocolNeeds};
use nitori_driver::{call::RootOf, driver::Lend, need::Mut};

use crate::sessions::{WebTransportAuthority, WebTransportSessions, WebTransportSessionsRemains};

/// The sessions of a connection of the composition `T`.
pub(crate) type SessionsOf<T> = WebTransportSessions<
    LayerOf<<T as ConnectionComposition>::Choices>,
    StreamShareOf<<T as ConnectionComposition>::Choices>,
>;

/// What the driver lends the sessions of a connection of the composition
/// `T`. Not stable.
#[doc(hidden)]
pub type SessionNeeds<T> = Mut<SessionsOf<T>>;

/// A shared connection whose composition lists WebTransport
/// ([`Part`](crate::Part)) and HTTP Datagrams: its layer sends and receives
/// datagrams and tells whether the peer takes RESET_STREAM_AT frames, and
/// its driver has the driver parts of both. Not stable.
#[doc(hidden)]
pub trait WebTransportConnection:
    DatagramConnection<
        Choices: ConnectionChoices<
            Layer: WtLayer<StreamShareOf<<Self as hatate_connection::SharedConnection>::Choices>>,
        >,
        Composition: ConnectionComposition<
            Protocol: FindPartKept<Self::Composition, crate::Part>
                          + FindPartEnd<Self::Composition, Http>
                          + FindPartEnd<Self::Composition, DatagramPart>,
            Driver: Lend<
                RootOf<<Self::Composition as ConnectionComposition>::Driver>,
                SessionNeeds<Self::Composition>,
            > + Lend<
                RootOf<<Self::Composition as ConnectionComposition>::Driver>,
                ProtocolNeeds<Self::Composition, SessionsOf<Self::Composition>>,
            >,
        >,
    >
{
}

impl<S> WebTransportConnection for S
where
    S: DatagramConnection,
    LayerOf<S::Choices>: WtLayer<StreamShareOf<S::Choices>>,
    <S::Composition as ConnectionComposition>::Protocol: FindPartKept<S::Composition, crate::Part>
        + FindPartEnd<S::Composition, Http>
        + FindPartEnd<S::Composition, DatagramPart>,
    <S::Composition as ConnectionComposition>::Driver: Lend<
            RootOf<<S::Composition as ConnectionComposition>::Driver>,
            SessionNeeds<S::Composition>,
        > + Lend<
            RootOf<<S::Composition as ConnectionComposition>::Driver>,
            ProtocolNeeds<S::Composition, SessionsOf<S::Composition>>,
        >,
{
}

/// Borrows the WebTransport sessions from `connection`, or the outside
/// [`WebTransportSessionsRemains`] once the tree has been dropped.
pub(crate) fn lend_sessions<S: WebTransportConnection, R>(
    connection: &ConnectionHandle<S>,
    op: impl for<'a> FnOnce(
        ConnectionLoan<
            'a,
            S::Composition,
            SessionNeeds<S::Composition>,
            &'a mut WebTransportSessionsRemains,
        >,
    ) -> R,
) -> R {
    connection.lend_connection_with::<SessionNeeds<S::Composition>, WebTransportSessionsRemains, _>(
        WebTransportAuthority::grant(),
        WebTransportAuthority::grant(),
        op,
    )
}
