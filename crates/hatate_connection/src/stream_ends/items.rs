//! Forwards [`ReceiveItem`] and [`SendItem`] of an end to the component that
//! provides them ([`StreamEndCapabilities`](super::StreamEndCapabilities)).
//!
//! The view of an end borrows its components, and each poll makes a view of
//! the one it forwards to, wherever that is in the list. So the view of such a
//! component must keep nothing from one poll to the next, neither progress nor
//! a waker: that belongs in the component.
use core::{
    pin::{Pin, pin},
    task::{Context, Poll},
};

use nitori_call::Receiver;
use nitori_driver::nitori_hetero::position::In;
use nitori_io::{ReceiveItem, SendItem, Value};

use super::{
    ReceiveEndFamily, SendEndFamily,
    find::{ReceivesItems, SendsItems},
    parts::StreamEndParts,
};
use crate::{
    RequestStreamRole, SharedConnection,
    protocol::positions::{ListSlot, Position},
};

/// The position of the first component.
pub(crate) type First = In<0>;

type IndexOf<Q, P> = <P as Position<Q>>::Index;
type FoundFamily<Q, P> = <<P as ListSlot<IndexOf<Q, P>>>::Item as Receiver>::Family;

/// The view of an end with the components `P`: a borrow of them.
pub struct StreamEndView<'v, P>(&'v mut P);

impl<'v, P> StreamEndView<'v, P> {
    pub(super) const fn new(parts: &'v mut P) -> Self {
        Self(parts)
    }

    /// The first component.
    pub(crate) fn into_first(self) -> &'v mut <P as ListSlot<First>>::Item
    where
        P: ListSlot<First>,
    {
        self.0.slot_mut()
    }

    /// The component that `Q` finds.
    fn found<Q>(self: Pin<&mut Self>) -> Pin<&mut <P as ListSlot<IndexOf<Q, P>>>::Item>
    where
        P: Position<Q> + ListSlot<IndexOf<Q, P>, Item: Unpin>,
    {
        Pin::new(self.get_mut().0.slot_mut())
    }
}

/// Receives from the first component that receives items. Every poll makes a
/// new view of the component, which must keep nothing in it across polls.
impl<S, R, P> ReceiveItem for ReceiveEndFamily<S, R, P>
where
    S: SharedConnection,
    R: RequestStreamRole,
    P: StreamEndParts<S>
        + Position<ReceivesItems>
        + ListSlot<IndexOf<ReceivesItems, P>, Item: Receiver<Family: ReceiveItem> + Unpin>,
{
    type Item = <FoundFamily<ReceivesItems, P> as ReceiveItem>::Item;
    type Metadata = <FoundFamily<ReceivesItems, P> as ReceiveItem>::Metadata;
    type Error = <FoundFamily<ReceivesItems, P> as ReceiveItem>::Error;

    fn poll_receive_item<'v>(
        view: Pin<&mut StreamEndView<'v, P>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Value<Self::Item, Self::Metadata>>, Self::Error>>
    where
        Self: 'v,
    {
        let view = pin!(view.found::<ReceivesItems>().view());
        FoundFamily::<ReceivesItems, P>::poll_receive_item(view, cx)
    }
}

/// Sends to the first component that sends items. Every poll makes a new view
/// of the component, which must keep nothing in it across polls.
impl<S, R, P, Item, O> SendItem<Item, O> for SendEndFamily<S, R, P>
where
    S: SharedConnection,
    R: RequestStreamRole,
    P: StreamEndParts<S>
        + Position<SendsItems>
        + ListSlot<IndexOf<SendsItems, P>, Item: Receiver<Family: SendItem<Item, O>> + Unpin>,
{
    type Report = <FoundFamily<SendsItems, P> as SendItem<Item, O>>::Report;
    type Error = <FoundFamily<SendsItems, P> as SendItem<Item, O>>::Error;

    fn poll_send_item<'v>(
        view: Pin<&mut StreamEndView<'v, P>>,
        cx: &mut Context<'_>,
        value: &mut Option<Value<Item, &O>>,
    ) -> Poll<Result<Option<Self::Report>, Self::Error>>
    where
        Self: 'v,
    {
        let view = pin!(view.found::<SendsItems>().view());
        FoundFamily::<SendsItems, P>::poll_send_item(view, cx, value)
    }
}
