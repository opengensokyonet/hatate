//! Borrow, split and remove HTTP and datagram components.
use super::*;
use crate::DatagramSender;
use crate::{DatagramLimitsAccess, StopReceivingDatagrams};
use hatate_connection::{
    Split,
    protocol::stream_ends::{ReceiveParts, SendParts},
};
use nitori_call::Receiver;
use nitori_driver::nitori_hetero::list::List2;
use nitori_io::{ReceiveItem, SendItem};
#[test]
fn only_the_components_supply_datagram_operations() {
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

    controls::<DatagramReceive<Counted>>();
    controls::<DatagramSend<Counted>>();
    stops::<DatagramReceive<Counted>>();
    limits::<DatagramSend<Counted>, DatagramSender<Counted>>();
    receives::<DatagramReceive<Counted>>();
    sends::<DatagramSend<Counted>, DatagramSender<Counted>>();
    same::<ReceiveParts<Counted, Server>>(
        |a| a,
        |a: List2<HttpReceive<Counted, Server>, DatagramReceive<Counted>>| a,
    );
    same::<SendParts<Counted, Client>>(
        |a| a,
        |a: List2<HttpSend<Counted, Client>, DatagramSend<Counted>>| a,
    );
}
fn complete_ends(pair: &Pair) -> (Ends<Client>, ServerEnds) {
    let mut client = pair.open();
    pair.write(&mut client, extended()).unwrap();
    let BidirectionalStream { receive, send } = pair.accept_stream();
    (client, (receive, send))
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
    check(|(receive, send)| {
        (
            receive.take::<crate::Part>().value,
            send.take::<crate::Part>().value,
        )
    });
    check(|(receive, send)| {
        (
            send.take::<crate::Part>().value,
            receive.take::<crate::Part>().value,
        )
    });
}

#[test]
fn a_complete_end_moves_the_datagrams_to_a_queue_of_the_stream() {
    for moves in [
        (|(receive, _)| receive.part::<crate::Part>().move_to_stream_queue())
            as fn(&ServerEnds) -> _,
        |(_, send)| send.part::<crate::Part>().move_to_stream_queue(),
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
        assert_eq!(
            payload(receive_once!(*ends.0.part_mut::<crate::Part>())),
            item(b"one")
        );
    }
}

#[test]
fn a_complete_receiving_end_receives_and_stops() {
    for drain in [false, true] {
        let pair = Pair::new();
        let (_client, (mut receive, _send)) = complete_ends(&pair);
        let receive = receive.part_mut::<crate::Part>();
        for payload in [b"1", b"2", b"3"] {
            pair.datagram_to_server(0, payload);
        }
        let Poll::Ready(Ok(Some(first))) = receive_once!(*receive) else {
            panic!("a datagram waits");
        };
        assert_eq!((first.value, first.metadata), (item(b"1"), 1));
        if drain {
            receive.drain().unwrap();
        } else {
            receive.stop_receiving().unwrap();
            pair.datagram_to_server(0, b"late");
            assert_eq!(payload(receive_once!(*receive)), item(b"2"));
            assert_eq!(payload(receive_once!(*receive)), item(b"3"));
        }
        assert_eq!(receive_once!(*receive), Poll::Ready(Ok(None)));
    }
}

#[test]
fn a_complete_sending_end_sends_and_tells_the_limits() {
    let pair = Pair::new();
    let (mut client, (_receive, mut send)) = complete_ends(&pair);
    let component = send.part::<crate::Part>().limits().unwrap();
    let send = send.part_mut::<crate::Part>();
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
    let Split {
        first: head,
        second: other,
    } = receive.split_mut::<Http, crate::Part>();
    let mut datagram = pin!(other.receive_item_unpin());
    assert_eq!(payload(poll(datagram.as_mut())), item(b"early"));
    assert_eq!(head.id(), StreamId::new(0_u32.into()));
}
