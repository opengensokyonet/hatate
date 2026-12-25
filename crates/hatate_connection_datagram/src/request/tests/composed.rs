//! The components in the ends of a stream: how they are found, and what a
//! complete end forwards to them.
use hatate_connection::{
    LookupBy, ReceiveEnd, Removed, SendEnd,
    protocol::stream_ends::{ReceiveParts, SendParts, StreamEndCapabilities},
};
use nitori_call::Receiver;
use nitori_driver::{
    id::{False, True},
    nitori_hetero::list::{List0, List2, List3, List4},
};
use nitori_io::{ReceiveItem, SendItem};

use super::*;
use crate::request::{
    control::{DatagramLimitsAccess, StopReceivingDatagrams},
    ends::{
        DatagramReceiveTag, DatagramSendTag, HttpDatagramReceiveComponent,
        HttpDatagramSendComponent, LookupDatagramReceive, LookupDatagramSend, TakeDatagramReceive,
        TakeDatagramSend,
    },
};

/// Copies the receiver of an end that has one.
fn copy_receiver<E: LookupDatagramReceive<I>, I>(
    end: &mut E,
) -> <E::Item as HttpDatagramReceiveComponent>::ReceiverCopy {
    end.get_by_mut().share_receiver()
}

fn copy_sender<E: LookupDatagramSend<I>, I>(
    end: &mut E,
) -> <E::Item as HttpDatagramSendComponent>::SenderCopy {
    end.get_by_mut().share_sender()
}

fn take_receiver<E: TakeDatagramReceive<I>, I>(end: E) -> Removed<E::Item, E::Rest> {
    end.take_by()
}

fn take_sender<E: TakeDatagramSend<I>, I>(end: E) -> Removed<E::Item, E::Rest> {
    end.take_by()
}

#[test]
fn the_components_are_found_by_what_they_do() {
    let pair = Pair::new();
    let (_client, server) = pair.request(extended("unlisted"));
    let id = server.id;
    let mut receiving = List3((), (), server.receive, List0);
    let mut sending = List3((), (), server.send, List0);
    let mut receiver = copy_receiver(&mut receiving);
    let sender = copy_sender(&mut sending);
    pair.datagram_to_server(0, b"one");
    assert_eq!(payload(receive_once!(receiver)), item(b"one"));
    assert!(sender.limits().unwrap().is_some());
    assert_eq!(
        LookupBy::<DatagramReceiveTag, _>::get_by(&receiving).stream(),
        id
    );
    assert_eq!(
        LookupBy::<DatagramSendTag, _>::get_by(&sending).stream(),
        id
    );

    // Taking them out leaves them as they are.
    let Removed { value, rest } = take_receiver(receiving);
    assert_eq!(value.stream(), id);
    let _: List2<(), (), List0> = rest;
    let Removed { value, .. } = take_sender(sending);
    assert_eq!(value.stream(), id);
}

/// What the complete ends of a stream do with datagrams.
#[test]
fn the_complete_ends_forward_to_the_components() {
    fn controls<E: HttpDatagramControl>() {}
    fn stops<E: StopReceivingDatagrams<Error = NoDatagramSemanticsError>>() {}
    fn limits<E, C: DatagramLimitsAccess>()
    where
        E: DatagramLimitsAccess<Error = C::Error>,
    {
    }
    fn receives<E>()
    where
        E: Receiver<
            Family: ReceiveItem<Item = Bytes, Metadata = u64, Error = NoDatagramSemanticsError>,
        >,
    {
    }
    fn sends<E, C: Receiver<Family: SendItem<Bytes, ()>>>()
    where
        E: Receiver<
            Family: SendItem<
                Bytes,
                (),
                Report = (),
                Error = <C::Family as SendItem<Bytes, ()>>::Error,
            >,
        >,
    {
    }
    fn same<A>(_: fn(A) -> A, _: fn(A) -> A) {}

    fn each<R: RequestStreamRole>() {
        type Receiving<R> = ReceiveEnd<Counted, R>;
        type Sending<R> = SendEnd<Counted, R>;
        controls::<Receiving<R>>();
        controls::<Sending<R>>();
        stops::<Receiving<R>>();
        limits::<Sending<R>, DatagramSend<Counted>>();
    }
    each::<Client>();
    each::<Server>();
    receives::<ReceiveEnd<Counted, Server>>();
    sends::<SendEnd<Counted, Server>, DatagramSend<Counted>>();

    // Only this part puts something there.
    same::<ReceiveParts<Counted, Server>>(
        |parts| parts,
        |parts: List4<(), (), DatagramReceive<Counted>, (), List0>| parts,
    );
    same::<SendParts<Counted, Client>>(
        |parts| parts,
        |parts: List4<(), (), DatagramSend<Counted>, (), List0>| parts,
    );
}

#[test]
fn each_component_says_which_items_it_exchanges() {
    fn receives<C: StreamEndCapabilities<ProvidesReceiveItem = True, ProvidesSendItem = False>>() {}
    fn sends<C: StreamEndCapabilities<ProvidesReceiveItem = False, ProvidesSendItem = True>>() {}
    receives::<DatagramReceive<Counted>>();
    sends::<DatagramSend<Counted>>();
}
