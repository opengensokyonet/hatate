//! A protocol that takes the datagrams of a request over.
use hatate_connection::{ConnectionEnded, error::ConnectionEndedError, quic::DatagramFrameLimits};

use super::{
    owner::{OwnerAuthority, OwnerState},
    sending::{Borrowing, Failure, send},
    *,
};
use crate::request::{
    ends::{HttpDatagramReceiveComponent as _, HttpDatagramSendComponent as _},
    protocol::{ProtocolLoan, Takeover},
    send::DatagramSender,
};

/// Lends the state of the protocol and the datagrams of the request, on a
/// connection that lives.
macro_rules! lend {
    ($receiver:expr, $op:expr) => {
        $receiver.with_protocol::<OwnerState, (), _>(OwnerAuthority, (), |loan| match loan {
            Ok(loan) => live(loan, $op),
            Err(ConnectionEnded { end, .. }) => panic!("the connection lives: {end:?}"),
        })
    };
}

/// Gives a closure the type that lets it take a loan of any lifetime.
fn live<R>(
    loan: ProtocolLoan<'_, Mine, OwnerState>,
    op: impl FnOnce(ProtocolLoan<'_, Mine, OwnerState>) -> R,
) -> R {
    op(loan)
}

/// A request for the protocol, whose head the server read, and a receiver.
fn owned(pair: &Pair) -> (Ends<Client>, Ends<Server>, DatagramReceiver<Counted>) {
    let (client, mut server) = pair.request(extended("owned"));
    pair.read_head(&mut server);
    let receiver = server.receive.share_receiver();
    (client, server, receiver)
}

const LIMITS: DatagramFrameLimits = DatagramFrameLimits {
    guaranteed: 4,
    peer: 4,
};

type ForProtocol = Poll<Option<Value<Bytes, u64>>>;

fn receive_with(receiver: &mut DatagramReceiver<Counted>, waker: &Waker) -> ForProtocol {
    receiver.poll_receive_for_protocol::<OwnerState>(
        &mut Context::from_waker(waker),
        OwnerAuthority,
        |owner, _| owner.delivers,
    )
}

fn receive(receiver: &mut DatagramReceiver<Counted>) -> ForProtocol {
    receive_with(receiver, Waker::noop())
}

fn numbered(value: &'static [u8], metadata: u64) -> ForProtocol {
    Poll::Ready(Some(Value {
        value: item(value),
        metadata,
    }))
}

#[test]
fn only_what_nobody_used_can_be_taken_over() {
    type Prepare = fn(&mut Ends<Server>);
    let cases: [(Prepare, Takeover); 8] = [
        (|_| (), Takeover::Available),
        (
            |server| server.receive.move_to_stream_queue().unwrap(),
            Takeover::Available,
        ),
        (
            |server| server.receive.disable_fallback().unwrap(),
            Takeover::Available,
        ),
        (
            |server| assert!(receive_once!(server.receive).is_pending()),
            Takeover::AlreadyOpen,
        ),
        (
            |server| send(&mut server.send, b"used").unwrap(),
            Takeover::AlreadyOpen,
        ),
        (
            |server| server.receive.stop_receiving().unwrap(),
            Takeover::AlreadyOpen,
        ),
        (
            |server| server.send.close_datagrams().unwrap(),
            Takeover::AlreadyOpen,
        ),
        (
            |server| server.send.forbid_datagrams().unwrap(),
            Takeover::WithoutSemantics(NoDatagramSemanticsError),
        ),
    ];
    for (prepare, expected) in cases {
        let pair = Pair::new();
        // The connection does not know the protocol, so all of it is possible.
        let (_client, mut server) = pair.request(extended("unlisted"));
        pair.read_head(&mut server);
        prepare(&mut server);
        assert_eq!(
            lend!(server.receive, |loan| loan.datagrams.takeover()),
            expected
        );
    }
}

#[test]
fn a_protocol_takes_the_datagrams_over_with_its_state() {
    let pair = Pair::new();
    let (_client, server, receiver) = owned(&pair);
    pair.datagram_to_server(0, b"early");
    lend!(server.receive, |mut loan| {
        assert!(loan.datagrams.sent_h3_datagram());
        assert!(loan.local.settings_sent() && loan.peer.settings().is_some());
        assert_eq!(loan.datagrams.takeover(), Takeover::Available);
        loan.datagrams.take_over();
        assert_eq!(loan.datagrams.takeover(), Takeover::AlreadyOpen);
        loan.owner.delivers = true;
    });
    assert!(lend!(receiver, |loan| loan.owner.delivers));
    assert_eq!(
        server.receive.forbid_datagrams(),
        Err(DatagramControlError::AlreadyOpen)
    );
}

#[test]
fn a_protocol_holds_the_datagrams_back_until_it_delivers() {
    let pair = Pair::new();
    let (_client, server, mut receiver) = owned(&pair);
    lend!(server.receive, |mut loan| loan.datagrams.take_over());
    pair.datagram_to_server(0, b"one");
    let (waiting, waker) = task();
    assert!(receive_with(&mut receiver, &waker).is_pending());
    lend!(server.receive, |mut loan| {
        loan.owner.delivers = true;
        loan.datagrams.wake_receivers();
    });
    pair.settle();
    assert_eq!(waiting.woken(), 1);
    assert_eq!(receive(&mut receiver), numbered(b"one", 1));
    assert!(receive(&mut receiver).is_pending());
}

#[test]
fn a_receiver_that_stopped_waits_for_the_protocol_only_with_datagrams_left() {
    for left in [false, true] {
        let pair = Pair::new();
        let (_client, server, mut receiver) = owned(&pair);
        lend!(server.receive, |mut loan| loan.datagrams.take_over());
        if left {
            pair.datagram_to_server(0, b"one");
        }
        receiver.stop_receiving().unwrap();
        assert_eq!(receive(&mut receiver).is_pending(), left);
        receiver.drain().unwrap();
        assert_eq!(receive(&mut receiver), Poll::Ready(None));
    }
}

#[test]
fn a_protocol_ends_the_datagrams_with_or_without_those_that_wait() {
    for drain in [false, true] {
        let pair = Pair::new();
        let (_client, mut server, mut receiver) = owned(&pair);
        let mut sender = server.send.share_sender();
        lend!(server.receive, |mut loan| {
            loan.datagrams.take_over();
            loan.owner.delivers = true;
        });
        let (waiting, waker) = task();
        assert!(receive_with(&mut receiver, &waker).is_pending());
        pair.datagram_to_server(0, b"one");
        assert_eq!(waiting.woken(), 1);
        lend!(server.receive, |mut loan| {
            loan.datagrams.close_datagrams_for_protocol(drain);
        });
        assert_eq!(
            send(&mut sender, b"late"),
            Err(SendHttpDatagramError::SendSideClosed)
        );
        if !drain {
            assert_eq!(receive(&mut receiver), numbered(b"one", 1));
        }
        assert_eq!(receive(&mut receiver), Poll::Ready(None));
        // The stream goes on.
        pair.write(&mut server, response(200)).unwrap();
    }
}

#[test]
fn a_request_without_semantics_is_not_taken_over() {
    let pair = Pair::new();
    let (_client, mut server) = pair.request(get());
    let mut receiver = server.receive.share_receiver();
    pair.read_head(&mut server);
    lend!(server.receive, |mut loan| {
        loan.datagrams.take_over();
        loan.datagrams.close_datagrams_for_protocol(true);
        assert_eq!(
            loan.datagrams.takeover(),
            Takeover::WithoutSemantics(NoDatagramSemanticsError)
        );
    });
    assert_eq!(receive(&mut receiver), Poll::Ready(None));
}

#[test]
fn once_the_connection_ended_what_waits_is_given_without_asking() {
    let pair = Pair::new();
    let (_client, server, mut receiver) = owned(&pair);
    lend!(server.receive, |mut loan| loan.datagrams.take_over());
    pair.datagram_to_server(0, b"one");
    let (waiting, waker) = task();
    assert!(receive_with(&mut receiver, &waker).is_pending());
    pair.server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    pair.settle();
    assert_eq!(waiting.woken(), 1);
    assert_eq!(receive(&mut receiver), numbered(b"one", 1));
    assert_eq!(receive(&mut receiver), Poll::Ready(None));
    assert!(receiver.with_protocol::<OwnerState, (), _>(OwnerAuthority, (), |loan| loan.is_err()));
}

/// Sends what `slot` holds as the sender of a protocol does: only while the
/// protocol delivers, which is checked in the operation that sends it.
fn send_for_protocol(
    sender: &DatagramSender<Counted>,
    slot: &mut Option<Bytes>,
) -> Result<(), Failure> {
    let payload = slot.as_deref();
    sender.with_protocol::<OwnerState, (), _>(OwnerAuthority, (), |loan| match loan {
        Ok(mut loan) if loan.owner.delivers => {
            loan.datagrams.send_datagram(loan.peer, loan.local, payload)
        }
        Ok(_) => Err(SendHttpDatagramError::SendSideClosed),
        Err(ConnectionEnded { end, .. }) => Err(ConnectionEndedError { end }.into()),
    })?;
    drop(slot.take());
    Ok(())
}

#[test]
fn a_protocol_that_is_against_it_sends_nothing_and_leaves_the_payload() {
    let pair = Pair::new();
    let (mut client, mut server, _receiver) = owned(&pair);
    let sender = server.send.share_sender();
    let (dropped, owner) = Borrowing::new(&pair.server.shared);
    let mut slot = Some(Bytes::from_owner(owner));
    let borrows = pair.server.borrows(|| {
        assert_eq!(
            send_for_protocol(&sender, &mut slot),
            Err(SendHttpDatagramError::SendSideClosed)
        );
    });
    assert_eq!(borrows, 1);
    assert_eq!(slot.as_deref(), Some(&b"owned"[..]));
    assert_eq!(dropped.load(Ordering::Relaxed), 0);
    pair.settle();
    assert!(receive_once!(client.receive).is_pending());
    lend!(server.receive, |mut loan| {
        // Nothing was used.
        assert_eq!(loan.datagrams.takeover(), Takeover::Available);
        loan.datagrams.take_over();
        loan.owner.delivers = true;
    });

    send_for_protocol(&sender, &mut slot).unwrap();
    assert_eq!(slot, None);
    // Its owner could borrow the connection.
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    pair.settle();
    assert_eq!(payload(receive_once!(client.receive)), item(b"owned"));
}

#[test]
fn a_protocol_is_told_the_same_as_any_sender() {
    type Prepare = fn(&Pair, &mut Ends<Server>);
    type Expected = fn(&Failure) -> bool;
    let cases: [(Prepare, Expected); 5] = [
        (
            |pair, server| {
                server.receive.forbid_datagrams().unwrap();
                pair.server.layer.set_datagram_send_queue_full(true);
            },
            |error| matches!(error, SendHttpDatagramError::WithoutSemantics { .. }),
        ),
        (
            |pair, server| {
                server.send.close_datagrams().unwrap();
                pair.server.layer.set_datagram_send_queue_full(true);
            },
            |error| matches!(error, SendHttpDatagramError::SendSideClosed),
        ),
        (
            |pair, _| pair.server.layer.set_datagram_frame_limits(Some(LIMITS)),
            |error| matches!(error, SendHttpDatagramError::TooLarge { limit: 3 }),
        ),
        (
            |pair, _| pair.server.layer.set_datagram_send_queue_full(true),
            |error| matches!(error, SendHttpDatagramError::Layer { .. }),
        ),
        (
            |pair, server| {
                server.send.close_datagrams().unwrap();
                pair.server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
                pair.settle();
            },
            |error| matches!(error, SendHttpDatagramError::ConnectionEnded { .. }),
        ),
    ];
    for (index, (prepare, expected)) in cases.into_iter().enumerate() {
        let pair = Pair::new();
        let (_client, mut server) = pair.request(extended("unlisted"));
        pair.read_head(&mut server);
        lend!(server.receive, |loan| loan.owner.delivers = true);
        let sender = server.send.share_sender();
        prepare(&pair, &mut server);
        let mut slot = Some(item(b"four"));
        let refused = send_for_protocol(&sender, &mut slot).unwrap_err();
        assert!(expected(&refused), "{index}: {refused:?}");
        assert_eq!(slot, Some(item(b"four")), "{index}");
        assert_eq!(send(&mut server.send, b"four"), Err(refused), "{index}");
    }
}
