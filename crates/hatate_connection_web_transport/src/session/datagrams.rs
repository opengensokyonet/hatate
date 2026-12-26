//! The handles with which the application sends and receives the datagrams of a
//! session ([`WtDatagramSender`], [`WtDatagramReceiver`]).
//!
//! The session answers for the datagrams of its request from the declaration
//! on. Whether they go through depends on where the session is, which is asked
//! in the operation of the connection that sends or receives.
use core::{
    fmt,
    pin::Pin,
    task::{Context, Poll},
};

use bytes::Bytes;
use hatate_connection::{
    ConnectionEnded, LayerOf, SharedConnection,
    error::ConnectionEndedError,
    quic::{DatagramLayer, QuicLayer, StreamId},
};
use hatate_connection_datagram::{
    DatagramLimits, DatagramLimitsAccess, DatagramLimitsError, DatagramReceiver, DatagramSender,
    NoDatagramSemanticsError, ProtocolLoan, SendHttpDatagramError, StopReceivingDatagrams,
};
use nitori_call::{BorrowedReceiver, family_receiver};
use nitori_io::{ReceiveItem, SendItem, Value};

use super::SessionState;
use crate::{
    connection::{SessionsOf, WebTransportConnection},
    sessions::{WebTransportAuthority, WebTransportSessionsRemains},
};

type LayerErrorOf<S> = <LayerOf<<S as SharedConnection>::Choices> as QuicLayer>::Error;

/// Receives the datagrams of a session ([draft §4.4]), an item each.
///
/// All clones receive from one queue, and each datagram goes to one of them.
/// Those that came early wait until this endpoint established the session. If
/// the session ends before that, they are dropped, and `None` is given. A
/// session that was established gives what waited when it ended, and then
/// `None`. If a side of the CONNECT stream closed before the declaration, it
/// gives `None` from the start ([`Session::declare`](crate::Session::declare)).
///
/// It stops receiving ([`StopReceivingDatagrams`]), also before the session is
/// established: [`drain`](StopReceivingDatagrams::drain) has a receiver that
/// waits get `None` at once, and so does
/// [`stop_receiving`](StopReceivingDatagrams::stop_receiving) when no datagram
/// waits. It does not decide who answers for the datagrams of the request, which
/// the session does:
///
/// ```compile_fail,E0277
/// use hatate_connection_datagram::HttpDatagramControl;
/// use hatate_connection_web_transport::WtDatagramReceiver;
/// # use std::{cell::RefCell, rc::Rc};
/// # use hatate_connection::{Http, LayerChoices, ConnectionDriver, test_support::MemoryLayer};
/// # struct Mine;
/// # hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [
/// #     Http, hatate_connection_extended_connect::Part,
/// #     hatate_connection_datagram::Part, hatate_connection_web_transport::Part,
/// # ]);
/// # type Connection = Rc<RefCell<ConnectionDriver<Mine>>>;
///
/// fn decides<T: HttpDatagramControl>() {}
/// decides::<WtDatagramReceiver<Connection>>();
/// ```
///
/// [draft §4.4]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4.4
pub struct WtDatagramReceiver<S: WebTransportConnection>(DatagramReceiver<S>);

/// Sends the datagrams of a session ([draft §4.4]), an item each.
///
/// All clones send as soon as the session is declared. Once it was rejected or
/// ended, also while its closing capsule is still being written, they fail with
/// [`SendHttpDatagramError::SendSideClosed`]. So they do from the start if a
/// side of the CONNECT stream closed before the declaration
/// ([`Session::declare`](crate::Session::declare)). It tells how large a datagram may
/// be ([`DatagramLimitsAccess`]). It does not decide who answers for the
/// datagrams of the request, which the session does:
///
/// ```compile_fail,E0277
/// use hatate_connection_datagram::HttpDatagramControl;
/// use hatate_connection_web_transport::WtDatagramSender;
/// # use std::{cell::RefCell, rc::Rc};
/// # use hatate_connection::{Http, LayerChoices, ConnectionDriver, test_support::MemoryLayer};
/// # struct Mine;
/// # hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [
/// #     Http, hatate_connection_extended_connect::Part,
/// #     hatate_connection_datagram::Part, hatate_connection_web_transport::Part,
/// # ]);
/// # type Connection = Rc<RefCell<ConnectionDriver<Mine>>>;
///
/// fn decides<T: HttpDatagramControl>() {}
/// decides::<WtDatagramSender<Connection>>();
/// ```
///
/// [draft §4.4]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4.4
pub struct WtDatagramSender<S: WebTransportConnection> {
    datagrams: DatagramSender<S>,
    session: StreamId,
}

impl<S: WebTransportConnection> WtDatagramReceiver<S> {
    pub(super) const fn new(datagrams: DatagramReceiver<S>) -> Self {
        Self(datagrams)
    }

    /// Borrows the sessions of the connection together with the datagrams of
    /// this one, or what the connection left of the sessions as it ended.
    pub(super) fn with_session<Out>(
        &self,
        op: impl for<'a> FnOnce(
            Result<
                ProtocolLoan<'a, S::Composition, SessionsOf<S::Composition>>,
                ConnectionEnded<&'a mut WebTransportSessionsRemains>,
            >,
        ) -> Out,
    ) -> Out {
        self.0.with_protocol(
            WebTransportAuthority::grant(),
            WebTransportAuthority::grant(),
            op,
        )
    }
}

impl<S: WebTransportConnection> WtDatagramSender<S> {
    pub(super) const fn new(datagrams: DatagramSender<S>, session: StreamId) -> Self {
        Self { datagrams, session }
    }
}

/// The clone waits on its own.
impl<S: WebTransportConnection> Clone for WtDatagramReceiver<S> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<S: WebTransportConnection> Clone for WtDatagramSender<S> {
    fn clone(&self) -> Self {
        Self {
            datagrams: self.datagrams.clone(),
            session: self.session,
        }
    }
}

impl<S: WebTransportConnection> fmt::Debug for WtDatagramReceiver<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WtDatagramReceiver").finish_non_exhaustive()
    }
}

impl<S: WebTransportConnection> fmt::Debug for WtDatagramSender<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WtDatagramSender")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

family_receiver!(impl [S: WebTransportConnection] for WtDatagramReceiver<S>);
family_receiver!(impl [S: WebTransportConnection] for WtDatagramSender<S>);

impl<S: WebTransportConnection> ReceiveItem for WtDatagramReceiver<S> {
    type Item = Bytes;
    type Metadata = <LayerOf<S::Choices> as DatagramLayer>::DatagramMetadata;
    type Error = NoDatagramSemanticsError;

    fn poll_receive_item<'v>(
        host: Pin<&mut BorrowedReceiver<'v, Self>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Value<Bytes, Self::Metadata>>, NoDatagramSemanticsError>>
    where
        Self: 'v,
    {
        // The session is one that is declared, so the request has datagram
        // semantics.
        host.get_pin_mut()
            .get_mut()
            .0
            .poll_receive_for_protocol::<SessionsOf<S::Composition>>(
                cx,
                WebTransportAuthority::grant(),
                |sessions, stream| sessions.state(stream) != SessionState::Declared,
            )
            .map(Ok)
    }
}

impl<S: WebTransportConnection> SendItem<Bytes, ()> for WtDatagramSender<S> {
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
        this.datagrams
            .with_protocol::<SessionsOf<S::Composition>, WebTransportSessionsRemains, _>(
                WebTransportAuthority::grant(),
                WebTransportAuthority::grant(),
                |loan| match loan {
                    Ok(loan) if loan.owner.state(this.session) == SessionState::Rejected => {
                        Err(SendHttpDatagramError::SendSideClosed)
                    }
                    Ok(mut loan) => loan.datagrams.send_datagram(loan.peer, loan.local, payload),
                    Err(ended) => Err(ConnectionEndedError { end: ended.end }.into()),
                },
            )?;
        // What owns the payload may use the connection as it is dropped, and
        // nothing borrows that here.
        Poll::Ready(Ok(value.take().map(|_| ())))
    }
}

impl<S: WebTransportConnection> StopReceivingDatagrams for WtDatagramReceiver<S> {
    type Error = NoDatagramSemanticsError;

    fn stop_receiving(&self) -> Result<(), NoDatagramSemanticsError> {
        self.0.stop_receiving()
    }
    fn drain(&self) -> Result<(), NoDatagramSemanticsError> {
        self.0.drain()
    }
}

impl<S: WebTransportConnection> DatagramLimitsAccess for WtDatagramSender<S> {
    type Error = DatagramLimitsError<LayerErrorOf<S>>;

    fn limits(&self) -> Result<Option<DatagramLimits>, Self::Error> {
        self.datagrams.limits()
    }
}
