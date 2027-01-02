//! What the sessions of the application reach of their connection
//! ([`WebTransportConnection`]): the session kept on the connection node, on its
//! own, or together with the datagrams of its request.
use hatate_connection::{
    ConnectionChoices, ConnectionComposition, ConnectionHandle, ConnectionLoan, LayerOf,
    StreamShareOf, protocol::FindPartKept, quic::WtLayer,
};
use hatate_connection_datagram::{DatagramConnection, ProtocolNeeds};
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
            Protocol: FindPartKept<Self::Composition, crate::Part>,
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
    <S::Composition as ConnectionComposition>::Protocol: FindPartKept<S::Composition, crate::Part>,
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

/// Why the local session limit could not be changed. The previous limit
/// and all existing sessions remain in effect on a live connection.
#[derive(Clone, Debug, PartialEq, Eq, snafu::Snafu)]
#[snafu(module)]
pub enum SetMaxSessionsError {
    /// The connection ended before the change.
    #[snafu(display("the connection ended before the session limit could be set"))]
    ConnectionEnded {
        /// The connection's final state.
        source: hatate_connection::error::ConnectionEndedError,
    },
    /// Wait for the complete peer SETTINGS frame before enabling pooling.
    #[snafu(display("peer settings are pending"))]
    SettingsPending,
    /// At least one endpoint omitted all nonzero initial limits.
    #[snafu(display("multiple sessions require negotiated WebTransport flow control"))]
    FlowControlDisabled,
    /// Finish enough sessions before lowering the limit.
    #[snafu(display("the requested limit is below the number of reserved sessions"))]
    InUse,
}

/// Set this endpoint's concurrent WebTransport session limit (default one).
///
/// A limit above one requires both endpoints to have advertised at least
/// one nonzero initial flow-control limit on this connection. Call after
/// [`ConnectionHandle::peer_settings`] and before starting additional CONNECT
/// requests. The draft-02/07 compatibility entry point remains exclusive.
///
/// Draft-17 §§5.1–5.2 define no SETTINGS parameter for this local quota.
/// Each endpoint counts its own declarations until rejection or termination.
/// Clients must serialize admission through sending the request head and
/// declaring the session when racing for the last slot. The server can
/// independently reject excess requests with H3_REQUEST_REJECTED.
///
/// # Errors
///
/// Returns [`SetMaxSessionsError`] if the connection ended, flow control
/// is pending or disabled for a limit above one, or the new limit would
/// exclude an already reserved session.
pub fn set_max_sessions<S: WebTransportConnection>(
    connection: &ConnectionHandle<S>,
    max_sessions: core::num::NonZeroUsize,
) -> Result<(), SetMaxSessionsError> {
    // Once received, SETTINGS are immutable for this connection.
    let peer = connection.with_peer_settings(crate::flow::Limits::peer);
    lend_sessions(connection, |loan| {
        let sessions = match loan {
            ConnectionLoan::Live(sessions) => sessions,
            ConnectionLoan::Ended(ended) => {
                return Err(SetMaxSessionsError::ConnectionEnded {
                    source: hatate_connection::error::ConnectionEndedError { end: ended.end },
                });
            }
        };
        if max_sessions.get() > 1 {
            let peer = peer.ok_or(SetMaxSessionsError::SettingsPending)?;
            if !sessions.streams.local.negotiated_with(peer) {
                return Err(SetMaxSessionsError::FlowControlDisabled);
            }
        }
        if max_sessions.get() < sessions.count() {
            return Err(SetMaxSessionsError::InUse);
        }
        sessions.max_sessions = max_sessions;
        Ok(())
    })
}
