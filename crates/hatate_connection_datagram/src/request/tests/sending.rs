//! What a sender sends, what keeps it from sending, and what of that uses the
//! datagrams of the request.
use hatate_connection::{
    error::{ConnectionEnd, ConnectionEndedError},
    quic::{DatagramFrameLimits, SendDatagramError},
    test_support::MemoryLayerError,
};
use nitori_call::Receiver;
use nitori_io::SendItem;

use super::*;
use crate::{
    DatagramLimits, DatagramLimitsError,
    request::{control::DatagramLimitsAccess, ends::HttpDatagramSendComponent as _},
};

pub(super) type Failure = SendHttpDatagramError<MemoryLayerError>;

/// Polls a component or a copy once with `slot`, which never waits.
pub(super) fn send_from<T>(sender: &mut T, slot: &mut Option<Bytes>) -> Result<Option<()>, Failure>
where
    T: Receiver<Family: SendItem<Bytes, (), Report = (), Error = Failure>> + Unpin,
{
    let mut item = slot.take().map(|value| Value {
        value,
        metadata: &(),
    });
    let view = pin!(Pin::new(sender).view());
    let sent = T::Family::poll_send_item(view, &mut Context::from_waker(Waker::noop()), &mut item);
    *slot = item.map(|item| item.value);
    match sent {
        Poll::Ready(sent) => sent,
        Poll::Pending => panic!("a sender does not wait"),
    }
}

/// Sends `payload`, which leaves the slot only when it was sent.
pub(super) fn send<T>(sender: &mut T, payload: &'static [u8]) -> Result<(), Failure>
where
    T: Receiver<Family: SendItem<Bytes, (), Report = (), Error = Failure>> + Unpin,
{
    let mut slot = Some(item(payload));
    let sent = send_from(sender, &mut slot);
    match sent {
        Ok(report) => {
            assert_eq!((report, slot), (Some(()), None));
            Ok(())
        }
        Err(error) => {
            assert_eq!(slot, Some(item(payload)));
            Err(error)
        }
    }
}

/// Whether the datagrams of an extended CONNECT were used. The request is
/// forbidden to have any if they were not.
fn is_used(component: &impl HttpDatagramControl) -> bool {
    match component.forbid_datagrams() {
        Ok(()) => false,
        Err(DatagramControlError::AlreadyOpen) => true,
        Err(other) => panic!("{other}"),
    }
}

/// An extended CONNECT that the connection still answers for.
fn undecided(pair: &Pair) -> (Ends<Client>, Ends<Server>) {
    let (client, mut server) = pair.request(extended("unlisted"));
    pair.read_head(&mut server);
    (client, server)
}

#[test]
fn both_ends_send_and_receive_in_order() {
    let pair = Pair::new();
    let (mut client, mut server) = undecided(&pair);
    let mut copy = client.send.share_sender();
    send(&mut client.send, b"one").unwrap();
    send(&mut copy, b"two").unwrap();
    send(&mut copy.clone(), b"").unwrap();
    pair.settle();
    for expected in [&b"one"[..], b"two", b""] {
        assert_eq!(payload(receive_once!(server.receive)), expected);
    }
    assert!(receive_once!(server.receive).is_pending());

    send(&mut server.send, b"back").unwrap();
    pair.settle();
    assert_eq!(payload(receive_once!(client.receive)), item(b"back"));
}

#[test]
fn a_datagram_of_a_stream_that_the_server_still_reads_the_head_of_may_be_sent() {
    let pair = Pair::new();
    let (_client, mut server) = pair.request(get());
    send(&mut server.send, b"early").unwrap();
    // The application took it on itself that the request has semantics.
    pair.read_head(&mut server);
    assert_eq!(
        server.receive.forbid_datagrams(),
        Err(DatagramControlError::AlreadyOpen)
    );
}

/// What makes the layer refuse a datagram, and what then comes of it.
#[test]
fn what_the_layer_says_decides_whether_a_datagram_was_a_use() {
    type Prepare = fn(&MemoryLayer);
    let limits = DatagramFrameLimits {
        guaranteed: 4,
        peer: 4,
    };
    let cases: [(Prepare, Result<(), Failure>, bool); 5] = [
        (|_| (), Ok(()), true),
        (
            |layer| {
                layer.set_datagram_frame_limits(DatagramFrameLimits {
                    guaranteed: 4,
                    peer: 4,
                });
            },
            // The Quarter Stream ID takes one byte.
            Err(SendHttpDatagramError::TooLarge {
                limit: limits.peer - 1,
            }),
            true,
        ),
        (
            |layer| layer.set_datagram_send_queue_full(true),
            Err(SendHttpDatagramError::Layer {
                source: SendDatagramError::QueueFull,
            }),
            true,
        ),
        (
            |layer| layer.set_datagram_frame_limits(None),
            Err(SendHttpDatagramError::Layer {
                source: SendDatagramError::NotSupportedByPeer,
            }),
            false,
        ),
        (
            |layer| layer.close(ErrorCode::H3_NO_ERROR),
            Err(SendHttpDatagramError::Layer {
                source: SendDatagramError::LayerEnded {
                    error: MemoryLayerError,
                },
            }),
            false,
        ),
    ];
    for (prepare, expected, used) in cases {
        let pair = Pair::new();
        let (_client, mut server) = undecided(&pair);
        prepare(&pair.server.layer);
        assert_eq!(send(&mut server.send, b"four"), expected);
        assert_eq!(is_used(&server.receive), used, "{expected:?}");
    }
}

#[test]
fn a_payload_as_large_as_the_limit_is_sent() {
    let pair = Pair::new();
    let (_client, mut server) = undecided(&pair);
    pair.server
        .layer
        .set_datagram_frame_limits(DatagramFrameLimits {
            guaranteed: 1,
            peer: 5,
        });
    assert_eq!(
        server.send.limits(),
        Ok(Some(DatagramLimits {
            guaranteed: 0,
            peer: 4
        }))
    );
    send(&mut server.send, b"four").unwrap();
    pair.server.layer.set_datagram_frame_limits(None);
    assert_eq!(server.send.share_sender().limits(), Ok(None));
}

#[test]
fn an_empty_slot_only_tells_what_no_datagram_gets_past() {
    let pair = Pair::new();
    let (_client, mut server) = undecided(&pair);
    // Nothing of the layer is asked.
    pair.server.layer.set_datagram_frame_limits(None);
    assert_eq!(send_from(&mut server.send, &mut None), Ok(None));
    assert!(!is_used(&server.send));
    assert_eq!(
        send_from(&mut server.send, &mut None),
        Err(SendHttpDatagramError::WithoutSemantics {
            source: NoDatagramSemanticsError
        })
    );
}

#[test]
fn a_closed_direction_sends_nothing() {
    let pair = Pair::new();
    let (_client, mut server) = undecided(&pair);
    let mut copy = server.send.share_sender();
    // This comes before what the layer would say.
    pair.server.layer.set_datagram_frame_limits(None);
    pair.write(&mut server, response(200)).unwrap();
    server.writer.finish().unwrap();
    for sent in [
        send(&mut copy, b"late"),
        send(&mut server.send, b"late"),
        send_from(&mut copy, &mut None).map(drop),
    ] {
        assert_eq!(sent, Err(SendHttpDatagramError::SendSideClosed));
    }
    assert!(!is_used(&server.receive));
}

#[test]
fn closed_datagrams_stop_every_sender_and_leave_the_stream() {
    let pair = Pair::new();
    let (mut client, mut server) = undecided(&pair);
    let mut copy = server.send.share_sender();
    pair.datagram_to_server(0, b"early");
    server.receive.close_datagrams().unwrap();
    assert_eq!(
        send(&mut copy, b"late"),
        Err(SendHttpDatagramError::SendSideClosed)
    );
    assert!(matches!(
        receive_once!(server.receive),
        Poll::Ready(Ok(None))
    ));
    assert!(is_used(&server.send));
    pair.datagram_to_server(0, b"dropped");
    pair.write(&mut server, response(403)).unwrap();
    pair.read_head(&mut client);
}

#[test]
fn nothing_is_sent_until_both_settings_are_there_or_unless_both_allow_it() {
    let (layer, peer) = memory_layers();
    let client = End::new(layer, Role::Client, Config::default());
    let Poll::Ready(Ok(stream)) = poll(pin!(client.handle.open_request())) else {
        panic!("the peer allows streams");
    };
    let mut ends = client.ends(stream);
    let settle = || (0..20).for_each(|_| client.poll_driver());
    settle();
    assert_eq!(
        send(&mut ends.send, b"soon"),
        Err(SendHttpDatagramError::SettingsPending)
    );
    // Another try may succeed.
    assert_eq!(send_from(&mut ends.send, &mut None), Ok(None));

    // SETTINGS without SETTINGS_H3_DATAGRAM.
    peer.open_unidirectional().write(&[0x00, 0x04, 0x00]);
    settle();
    for sent in [
        send(&mut ends.send, b"never"),
        send_from(&mut ends.send, &mut None).map(drop),
    ] {
        assert_eq!(sent, Err(SendHttpDatagramError::NotNegotiated));
    }
    assert!(!is_used(&ends.receive));
}

#[test]
fn an_endpoint_that_did_not_send_the_setting_sends_no_datagram() {
    let pair = Pair::with(
        Config::default(),
        Config {
            h3_datagram: None,
            ..Config::default()
        },
    );
    let (_client, mut server) = undecided(&pair);
    assert_eq!(
        send(&mut server.send, b"never"),
        Err(SendHttpDatagramError::NotNegotiated)
    );
    // It also takes none.
    pair.datagram_to_server(0, b"unwanted");
    assert!(receive_once!(server.receive).is_pending());
}

#[test]
fn a_connection_that_ended_comes_before_every_other_reason() {
    let pair = Pair::new();
    let (_client, mut server) = undecided(&pair);
    server.receive.forbid_datagrams().unwrap();
    pair.server.handle.close(ErrorCode::H3_NO_ERROR).unwrap();
    pair.settle();
    let source = ConnectionEndedError {
        end: ConnectionEnd::Closed {
            code: ErrorCode::H3_NO_ERROR,
        },
    };
    assert_eq!(
        send(&mut server.send, b"late"),
        Err(SendHttpDatagramError::ConnectionEnded {
            source: source.clone()
        })
    );
    assert_eq!(
        server.send.limits(),
        Err(DatagramLimitsError::ConnectionEnded { source })
    );
}

#[test]
fn a_layer_that_ended_has_no_limits() {
    let pair = Pair::new();
    let (_client, server) = undecided(&pair);
    pair.server.layer.close(ErrorCode::H3_NO_ERROR);
    assert_eq!(
        server.send.limits(),
        Err(DatagramLimitsError::LayerEnded {
            error: MemoryLayerError
        })
    );
}

std::thread_local! {
    /// The connection that [`Borrowing`] borrows as it is dropped.
    static BORROWED: RefCell<Option<Counted>> = const { RefCell::new(None) };
}

/// The owner of a payload, or a task, that borrows the connection as it is
/// dropped, and counts how often that was possible.
pub(super) struct Borrowing(Arc<AtomicUsize>);

impl Borrowing {
    pub(super) fn new(connection: &Counted) -> (Arc<AtomicUsize>, Self) {
        BORROWED.set(Some(connection.clone()));
        let dropped = Arc::new(AtomicUsize::new(0));
        (dropped.clone(), Self(dropped))
    }
}

impl Drop for Borrowing {
    fn drop(&mut self) {
        BORROWED.with_borrow(|connection| {
            let connection = connection.as_ref().expect("the test sets it");
            connection.with(|_| self.0.fetch_add(1, Ordering::Relaxed));
        });
    }
}

impl AsRef<[u8]> for Borrowing {
    fn as_ref(&self) -> &[u8] {
        b"owned"
    }
}

impl Wake for Borrowing {
    fn wake(self: Arc<Self>) {
        drop(self);
    }
}

#[test]
fn the_owner_of_a_payload_is_dropped_while_nothing_borrows_the_connection() {
    let pair = Pair::new();
    let (_client, mut server) = undecided(&pair);
    let (dropped, owner) = Borrowing::new(&pair.server.shared);
    let mut slot = Some(Bytes::from_owner(owner));
    pair.server.layer.set_datagram_send_queue_full(true);
    send_from(&mut server.send, &mut slot).unwrap_err();
    assert_eq!(slot.as_deref(), Some(&b"owned"[..]));
    assert_eq!(dropped.load(Ordering::Relaxed), 0);

    pair.server.layer.set_datagram_send_queue_full(false);
    assert_eq!(send_from(&mut server.send, &mut slot), Ok(Some(())));
    assert_eq!(slot, None);
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    BORROWED.set(None);
}
