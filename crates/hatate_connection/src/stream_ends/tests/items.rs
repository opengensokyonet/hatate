//! Items through an end, to and from the component that exchanges them.
use alloc::{collections::VecDeque, rc::Rc, vec::Vec};
use core::{
    cell::Cell,
    panic::AssertUnwindSafe,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use std::panic::{catch_unwind, panic_any};

use nitori_call::{Receiver, ReceiverFamily};
use nitori_driver::{
    id::{False, True},
    nitori_hetero::list::list,
};
use nitori_io::{ReceiveItem, SendItem, Value};

use super::Counted;
use crate::{
    ConnectionDriver, ConnectionHandle, LookupBy, ReceiveEnd, Removed, SendEnd, Server,
    SharedConnection, SplitHeadAnd, TakeBy,
    protocol::stream_ends::{
        MatchCapability, StreamEndCapabilities, StreamEndPart, StreamEndParts,
    },
    quic::StreamId,
    unwinding::Steps,
};

/// A queue that items are received from and sent to, up to two of them.
#[derive(Default)]
struct Queue {
    items: VecDeque<u8>,
    /// How many views were made of it.
    views: Rc<Cell<usize>>,
    /// Whether making a view panics.
    panics: Rc<Cell<bool>>,
}

struct QueueFamily;

struct QueueView<'v>(Pin<&'v mut Queue>);

impl ReceiverFamily for QueueFamily {
    type ReceiverView<'v> = QueueView<'v>;
}

impl Receiver for Queue {
    type Family = QueueFamily;

    fn view<'v>(self: Pin<&'v mut Self>) -> QueueView<'v>
    where
        QueueFamily: 'v,
    {
        self.views.set(self.views.get() + 1);
        if self.panics.get() {
            panic_any("view");
        }
        QueueView(self)
    }
}

impl ReceiveItem for QueueFamily {
    type Item = u8;
    /// How many views of the queue were made, with the one it came through.
    type Metadata = usize;
    type Error = !;

    fn poll_receive_item<'v>(
        view: Pin<&mut QueueView<'v>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<Option<Value<u8, usize>>, !>>
    where
        Self: 'v,
    {
        let queue = &mut view.get_mut().0;
        let metadata = queue.views.get();
        match queue.items.pop_front() {
            Some(value) => Poll::Ready(Ok(Some(Value { value, metadata }))),
            None => Poll::Pending,
        }
    }
}

impl SendItem<u8, u8> for QueueFamily {
    type Report = usize;
    type Error = &'static str;

    /// Sends the item with the options added to it.
    fn poll_send_item<'v>(
        view: Pin<&mut QueueView<'v>>,
        _: &mut Context<'_>,
        value: &mut Option<Value<u8, &u8>>,
    ) -> Poll<Result<Option<usize>, &'static str>>
    where
        Self: 'v,
    {
        let queue = &mut view.get_mut().0;
        let report = queue.views.get();
        if queue.items.len() == 2 {
            return Poll::Ready(Err("full"));
        }
        Poll::Ready(Ok(value.take().map(|Value { value, metadata }| {
            queue.items.push_back(value + metadata);
            report
        })))
    }
}

impl StreamEndCapabilities for Queue {
    type ProvidesReceiveItem = True;
    type ProvidesSendItem = True;
    type HasConnection = False;
}

/// A first component that exchanges no items.
#[derive(Default)]
struct Other(Queue);

impl StreamEndCapabilities for Other {
    type ProvidesReceiveItem = False;
    type ProvidesSendItem = False;
    type HasConnection = False;
}

macro_rules! holds_nothing {
    ($($component:ty)+) => {$(
        impl<S: SharedConnection> StreamEndPart<S> for $component {
            type LocalDrop = ();

            fn connection(&self) -> Option<&ConnectionHandle<S>> {
                None
            }
            fn stream_id(&self) -> Option<StreamId> {
                None
            }
            fn is_exclusive(&self) -> bool {
                true
            }
            fn needs_driver(&mut self) -> bool {
                false
            }
            fn prepare_in_driver(
                &mut self,
                _: Option<&mut ConnectionDriver<S::Composition>>,
                (): &mut (),
            ) {
            }
            fn finish_outside_driver((): (), _: &mut Steps) {}
        }
    )+};
}
holds_nothing!(Queue Other);

struct Exchanges;
impl MatchCapability<Queue> for Exchanges {}
struct First;
impl MatchCapability<Other> for First {}

fn queue(items: &[u8]) -> (Queue, Rc<Cell<usize>>) {
    let queue = Queue {
        items: items.iter().copied().collect(),
        ..Queue::default()
    };
    let views = queue.views.clone();
    (queue, views)
}

fn receiving<P: StreamEndParts<Counted>>(parts: P) -> ReceiveEnd<Counted, Server, P> {
    ReceiveEnd::from_parts(parts)
}

fn sending<P: StreamEndParts<Counted>>(parts: P) -> SendEnd<Counted, Server, P> {
    SendEnd::from_parts(parts)
}

/// The items that polls of one view of `end` give until one waits, each with
/// how many views of the queue were made by then.
fn receive_all<E>(end: &mut E) -> Vec<(u8, usize)>
where
    E: Receiver<Family: ReceiveItem<Item = u8, Metadata = usize, Error = !>> + Unpin,
{
    let mut view = pin!(Pin::new(end).view());
    let mut received = Vec::new();
    let mut cx = Context::from_waker(Waker::noop());
    while let Poll::Ready(Ok(Some(item))) = E::Family::poll_receive_item(view.as_mut(), &mut cx) {
        received.push((item.value, item.metadata));
    }
    received
}

/// What each of three items sent through one view of `end` gives, and whether
/// the item was taken.
fn send_three<E>(end: &mut E) -> [(Result<Option<usize>, &'static str>, bool); 3]
where
    E: Receiver<Family: SendItem<u8, u8, Report = usize, Error = &'static str>> + Unpin,
{
    let mut view = pin!(Pin::new(end).view());
    let mut cx = Context::from_waker(Waker::noop());
    [1, 2, 3].map(|item| {
        let mut slot = Some(Value {
            value: item,
            metadata: &10,
        });
        let sent = E::Family::poll_send_item(view.as_mut(), &mut cx, &mut slot);
        let Poll::Ready(sent) = sent else {
            panic!("the queue does not wait");
        };
        (sent, slot.is_none())
    })
}

/// Wherever the component is: the first, behind the first, and in the second
/// segment of the list.
#[test]
fn every_poll_makes_a_view_of_the_component_that_receives() {
    fn check<P: StreamEndParts<Counted>>(in_list: impl FnOnce(Queue) -> P)
    where
        ReceiveEnd<Counted, Server, P>:
            Receiver<Family: ReceiveItem<Item = u8, Metadata = usize, Error = !>>,
    {
        let (queue, views) = queue(&[7, 8]);
        let mut end = receiving(in_list(queue));
        let _ = Pin::new(&mut end).view();
        assert_eq!(views.get(), 0, "the view of the end makes none");
        assert_eq!(receive_all(&mut end), [(7, 1), (8, 2)]);
        assert_eq!(views.get(), 3);
    }
    check(|queue| list![queue, ()]);
    check(|queue| list![(), (), queue]);
    check(|queue| list![(), (), (), (), (), (), (), (), queue]);
}

/// The component behind the first is found before and after the first was
/// taken out.
#[test]
fn an_end_whose_first_component_was_taken_out_goes_on_receiving() {
    let (queue_, _) = queue(&[7]);
    let mut end = receiving(list![Other::default(), (), queue_]);
    assert_eq!(receive_all(&mut end), [(7, 1)]);
    let SplitHeadAnd { head, other } = end.split_head_and_mut::<Exchanges, _>();
    core::mem::swap(&mut head.0, other);
    assert_eq!(receive_all(&mut end), []);
    let Removed { rest: mut end, .. } = TakeBy::<First, _>::take_by(end);
    LookupBy::<Exchanges, _>::get_by_mut(&mut end)
        .items
        .push_back(8);
    assert_eq!(receive_all(&mut end), [(8, 2)]);
}

/// Wherever the component is, as for receiving.
#[test]
fn an_item_that_is_not_accepted_stays_with_the_caller() {
    fn check<P: StreamEndParts<Counted>, I>(in_list: impl FnOnce(Queue) -> P)
    where
        SendEnd<Counted, Server, P>: Receiver<Family: SendItem<u8, u8, Report = usize, Error = &'static str>>
            + LookupBy<Exchanges, I, Item = Queue>,
    {
        let mut end = sending(in_list(Queue::default()));
        assert_eq!(
            send_three(&mut end),
            [
                (Ok(Some(1)), true),
                (Ok(Some(2)), true),
                (Err("full"), false),
            ]
        );
        assert_eq!(end.get_by().items, [11, 12]);
    }
    check(|queue| list![queue, ()]);
    check(|queue| list![(), queue]);
    check(|queue| list![(), (), (), (), (), (), (), (), queue]);
}

/// The next poll makes the view again, also through the same view of the end.
#[test]
fn a_view_that_could_not_be_made_costs_one_poll() {
    let (queue_, _) = queue(&[7]);
    let panics = queue_.panics.clone();
    let mut end = receiving(list![queue_]);
    let mut view = pin!(Pin::new(&mut end).view());
    let mut poll = || {
        catch_unwind(AssertUnwindSafe(|| {
            <ReceiveEnd<Counted, Server, _> as Receiver>::Family::poll_receive_item(
                view.as_mut(),
                &mut Context::from_waker(Waker::noop()),
            )
        }))
    };
    panics.set(true);
    assert!(poll().is_err());
    panics.set(false);
    let Ok(Poll::Ready(Ok(Some(item)))) = poll() else {
        panic!("the item is still there");
    };
    assert_eq!((item.value, item.metadata), (7, 2));
}
