//! The components in the ends of a stream: how they are found, and what a
//! complete end forwards to them.
use hatate_connection::{
    LookupBy, SplitHeadAnd,
    protocol::stream_ends::{ReceiveParts, SendParts, StreamEndCapabilities},
};
use nitori_call::Receiver;
use nitori_driver::{
    id::{False, True},
    nitori_hetero::list::{List2, List4},
};
use nitori_io::{ReceiveItem, SendItem};

use super::*;
use crate::{
    DatagramLimitsAccess, HttpDatagramReceiveComponent, HttpDatagramSendComponent,
    LookupDatagramReceive, LookupDatagramSend, StopReceivingDatagrams, TakeDatagramReceive,
    TakeDatagramSend,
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

/// What the complete ends of a stream can do with datagrams, whatever the role.
#[test]
fn the_complete_ends_have_the_operations_of_the_components() {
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

    // Besides HTTP/3, only this part puts something there.
    same::<ReceiveParts<Counted, Server>>(
        |parts| parts,
        |parts: List4<HttpReceive<Counted, Server>, (), DatagramReceive<Counted>, (), List0>| parts,
    );
    same::<SendParts<Counted, Client>>(
        |parts| parts,
        |parts: List4<HttpSend<Counted, Client>, (), DatagramSend<Counted>, (), List0>| parts,
    );
}

#[test]
fn each_component_says_which_items_it_exchanges() {
    fn receives<C: StreamEndCapabilities<ProvidesReceiveItem = True, ProvidesSendItem = False>>() {}
    fn sends<C: StreamEndCapabilities<ProvidesReceiveItem = False, ProvidesSendItem = True>>() {}
    receives::<DatagramReceive<Counted>>();
    sends::<DatagramSend<Counted>>();
}

/// A request whose ends the server has complete.
fn complete_ends(pair: &Pair) -> (Ends<Client>, ServerEnds) {
    let mut client = pair.open();
    pair.write(&mut client, extended("unlisted")).unwrap();
    let BidirectionalStream { receive, send } = pair.accept_stream();
    (client, (receive.into_end(), send.into_end()))
}

type ServerEnds = (ReceiveEnd<Counted, Server>, SendEnd<Counted, Server>);

#[test]
fn a_complete_end_controls_the_datagrams_of_its_request() {
    fn check<E: HttpDatagramControl, O: HttpDatagramControl>(split: fn(ServerEnds) -> (E, O)) {
        let without = Err(DatagramControlError::WithoutSemantics {
            source: NoDatagramSemanticsError,
        });
        type Control<E> = fn(&E) -> Result<(), DatagramControlError>;
        let cases: [(Control<E>, _); 3] = [
            (
                E::disable_fallback,
                Err(DatagramControlError::AlreadyAppManaged),
            ),
            (E::close_datagrams, Err(DatagramControlError::AlreadyOpen)),
            (E::forbid_datagrams, Ok(())),
        ];
        for (control, then_forbidden) in cases {
            let pair = Pair::new();
            let (_client, ends) = complete_ends(&pair);
            let (end, other) = split(ends);
            assert_eq!(control(&end), Ok(()));
            assert_eq!(other.forbid_datagrams(), then_forbidden);
            assert_eq!(end.forbid_datagrams(), then_forbidden);
            if then_forbidden.is_ok() {
                for refused in [
                    end.move_to_stream_queue(),
                    end.disable_fallback(),
                    end.close_datagrams(),
                ] {
                    assert_eq!(refused, without);
                }
            }
        }
    }
    check(|(receive, send)| (receive, send));
    check(|(receive, send)| (send, receive));
}

#[test]
fn a_complete_end_moves_the_datagrams_to_a_queue_of_the_stream() {
    for moves in [
        (|(receive, _)| receive.move_to_stream_queue()) as fn(&ServerEnds) -> _,
        |(_, send)| send.move_to_stream_queue(),
    ] {
        let one = QueueBounds {
            datagrams: NonZeroUsize::MIN,
            ..QueueBounds::default()
        };
        let pair = Pair::with(
            Config::default(),
            Config {
                unclaimed: one,
                ..Config::default()
            },
        );
        let (_client, mut ends) = complete_ends(&pair);
        let (_other_client, _other) = complete_ends(&pair);
        pair.datagram_to_server(0, b"one");
        moves(&ends).unwrap();
        // Otherwise this would take its place.
        pair.datagram_to_server(1, b"other");
        assert_eq!(payload(receive_once!(ends.0)), item(b"one"));
    }
}

#[test]
fn a_complete_receiving_end_receives_and_stops() {
    for drain in [false, true] {
        let pair = Pair::new();
        let (_client, (mut receive, _send)) = complete_ends(&pair);
        for payload in [b"1", b"2", b"3"] {
            pair.datagram_to_server(0, payload);
        }
        let Poll::Ready(Ok(Some(first))) = receive_once!(receive) else {
            panic!("a datagram waits");
        };
        assert_eq!((first.value, first.metadata), (item(b"1"), 1));
        if drain {
            receive.drain().unwrap();
        } else {
            receive.stop_receiving().unwrap();
            pair.datagram_to_server(0, b"late");
            assert_eq!(payload(receive_once!(receive)), item(b"2"));
            assert_eq!(payload(receive_once!(receive)), item(b"3"));
        }
        assert_eq!(receive_once!(receive), Poll::Ready(Ok(None)));
    }
}

#[test]
fn a_complete_sending_end_sends_and_tells_the_limits() {
    let pair = Pair::new();
    let (mut client, (_receive, mut send)) = complete_ends(&pair);
    let component = LookupBy::<DatagramSendTag, _>::get_by(&send)
        .limits()
        .unwrap();
    assert!(component.is_some());
    assert_eq!(send.limits(), Ok(component));
    send.sync_send_unpin(item(b"back"), ()).unwrap();
    pair.settle();
    assert_eq!(payload(receive_once!(client.receive)), item(b"back"));

    pair.server.layer.set_datagram_frame_limits(None);
    assert_eq!(send.limits(), Ok(None));
    assert!(send.sync_send_unpin(item(b"never"), ()).is_err());
}

#[test]
fn a_component_is_used_beside_the_frames_of_its_end() {
    let pair = Pair::new();
    let (_client, (mut receive, _send)) = complete_ends(&pair);
    pair.datagram_to_server(0, b"early");
    let SplitHeadAnd { head, other } = receive.split_head_and_mut::<DatagramReceiveTag, _>();
    let mut datagram = pin!(other.receive_item_unpin());
    assert_eq!(payload(poll(datagram.as_mut())), item(b"early"));
    assert_eq!(head.id(), StreamId::new(0_u32.into()));
}
