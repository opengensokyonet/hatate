//! The components of the connection node: what is shared among its calls
//! and the nodes below it.
use core::task::{Context, Poll, Waker};

use frunk_core::HList;
use hatate_wire::{
    Part, Role,
    frame::{GoawayId, PushId},
    settings::set::{Settings, SettingsOf},
};
use nitori_driver::id::Numbered;

use crate::error::{ConnectionEnd, ConnectionError, SendGoawayError};

/// The setting types of this connection's list of parts.
pub type PeerSettingList = <HList![Part] as SettingsOf>::Settings;

#[derive(Numbered)]
pub struct QuicTag;

/// The layer of QUIC the connection runs on, and the role of this endpoint.
pub struct Quic<Y> {
    pub(crate) layer: Y,
    pub(crate) role: Role,
}

impl<Y> Numbered for Quic<Y> {
    type Number = <QuicTag as Numbered>::Number;
}

impl<Y> Quic<Y> {
    pub(crate) const fn new(layer: Y, role: Role) -> Self {
        Self { layer, role }
    }
}

/// What ends the connection: the first failure, and the call waiting for it,
/// and how the connection ended once the closing call has settled it.
#[derive(Debug, Default, Numbered)]
pub struct Closing {
    pub(crate) failure: Option<ConnectionError>,
    /// How the connection ended, which the driver takes to complete with.
    pub(crate) end: Option<ConnectionEnd>,
    waker: Option<Waker>,
}

impl Closing {
    /// Records the failure that ends the connection, unless an earlier one
    /// does, and wakes the call that closes the layer.
    pub(crate) fn fail(&mut self, error: ConnectionError) {
        if self.failure.is_none() {
            self.failure = Some(error);
        }
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    /// Waits for a failure: `Ready` with it once there is one.
    pub(crate) fn poll_failure(&mut self, cx: &mut Context<'_>) -> Poll<ConnectionError> {
        if let Some(error) = &self.failure {
            return Poll::Ready(error.clone());
        }
        self.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// What the peer's control stream and QPACK streams have given so far.
#[derive(Numbered)]
pub struct PeerSide {
    pub(crate) control: bool,
    pub(crate) qpack_encoder: bool,
    pub(crate) qpack_decoder: bool,
    pub(crate) settings: Option<Settings<PeerSettingList>>,
    pub(crate) goaway: Option<GoawayId>,
    pub(crate) max_push_id: Option<PushId>,
}

impl PeerSide {
    pub(crate) fn new() -> Self {
        Self {
            control: false,
            qpack_encoder: false,
            qpack_decoder: false,
            settings: None,
            goaway: None,
            max_push_id: None,
        }
    }
}

/// What this endpoint is asked to send on its control stream after its
/// SETTINGS: the GOAWAY frame asked for last, which is the only one that is
/// sent, since an identifier only ever lowers.
#[derive(Debug, Default, Numbered)]
pub struct LocalSide {
    /// The identifier asked for last.
    requested: Option<GoawayId>,
    /// Whether the frame for `requested` is yet to be sent.
    unsent: bool,
    waker: Option<Waker>,
}

impl LocalSide {
    /// Asks for a GOAWAY frame with `id` ([RFC 9114 §5.2]), by an endpoint
    /// in `role`. A frame asked for before the previous one was sent
    /// replaces it.
    ///
    /// # Errors
    ///
    /// [`SendGoawayError::NotRequestStream`] for a server naming a stream
    /// that is not a client-initiated bidirectional one,
    /// [`SendGoawayError::Increased`] for an identifier above the one asked
    /// for before.
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub(crate) fn request_goaway(
        &mut self,
        id: GoawayId,
        role: Role,
    ) -> Result<(), SendGoawayError> {
        if role == Role::Server && id.get().get() % 4 != 0 {
            return Err(SendGoawayError::NotRequestStream { id });
        }
        if let Some(previous) = self.requested
            && id.get().get() > previous.get().get()
        {
            return Err(SendGoawayError::Increased {
                previous,
                requested: id,
            });
        }
        self.requested = Some(id);
        self.unsent = true;
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
        Ok(())
    }

    /// The GOAWAY frame to send next, waiting for one.
    pub(crate) fn poll_goaway(&mut self, cx: &mut Context<'_>) -> Poll<GoawayId> {
        match self.requested {
            Some(id) if self.unsent => {
                self.unsent = false;
                Poll::Ready(id)
            }
            _ => {
                self.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}
