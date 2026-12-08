//! The components of the connection node: what is shared among its calls
//! and the nodes below it.
use alloc::vec::Vec;
use core::{
    marker::PhantomData,
    task::{Context, Poll, Waker},
};

use hatate_wire::{
    Part, Role,
    frame::{GoawayId, PushId},
    settings::set::{Settings, SettingsOf},
};
use nitori_driver::id::Numbered;

use crate::error::ConnectionError;

/// The setting types of this connection's list of parts.
pub type PeerSettingList = <HList![Part] as SettingsOf>::Settings;

use frunk_core::HList;

#[derive(Numbered)]
pub struct QuicTag;

/// The layer of QUIC the connection runs on, and the role of this endpoint.
pub struct Quic<Y> {
    pub(crate) layer: Y,
    pub(crate) role: Role,
    marker: PhantomData<fn() -> Y>,
}

impl<Y> Numbered for Quic<Y> {
    type Number = <QuicTag as Numbered>::Number;
}

impl<Y> Quic<Y> {
    pub(crate) const fn new(layer: Y, role: Role) -> Self {
        Self {
            layer,
            role,
            marker: PhantomData,
        }
    }
}

/// What ends the connection: the first failure, and the call waiting for it.
#[derive(Debug, Default, Numbered)]
pub struct Closing {
    pub(crate) failure: Option<ConnectionError>,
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

    /// Waits for a failure: `Ready` once there is one.
    pub(crate) fn poll_failure(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        if self.failure.is_some() {
            return Poll::Ready(());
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
/// SETTINGS.
#[derive(Debug, Default, Numbered)]
pub struct LocalSide {
    goaways: Vec<GoawayId>,
    waker: Option<Waker>,
}

impl LocalSide {
    /// Asks for a GOAWAY frame with `id` ([RFC 9114 §5.2]).
    ///
    /// [RFC 9114 §5.2]: https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2
    pub(crate) fn request_goaway(&mut self, id: GoawayId) {
        self.goaways.push(id);
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }

    /// The next GOAWAY frame to send, waiting for one.
    pub(crate) fn poll_goaway(&mut self, cx: &mut Context<'_>) -> Poll<GoawayId> {
        if self.goaways.is_empty() {
            self.waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(self.goaways.remove(0))
    }
}
