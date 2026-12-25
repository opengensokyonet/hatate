//! Decisions on a request, including a decision by a detached handle.
use super::*;

#[test]
fn undecided_datagrams_survive_handle_transfers_and_a_server_response() {
    use crate::{DatagramReceiveExt as _, DatagramSendExt as _};
    use nitori_sync::IsExclusive;
    let (client, shared) = server(Config::default());
    client.send_datagram(datagram(0, b"A")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    assert_eq!(kept(&shared, stream(0)), (None, vec![stream(0)]));
    let opened = open_request(&client);
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    let handle = ConnectionHandle::new(shared.clone());
    let Poll::Ready(Ok(mut request)) = poll(pin!(handle.accept_request())) else {
        panic!("expected a request");
    };
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0)]));
    let rx = request.receive.datagram_receiver().unwrap();
    let send = request.send.split_datagrams().unwrap();
    let tx = send.datagrams.clone();
    request.send = send.stream.reunite(send.datagrams).unwrap();
    assert!(!request.receive.is_exclusive());
    assert!(!request.send.is_exclusive());
    client.send_datagram(datagram(0, b"B")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    assert!(matches!(
        poll(pin!(request.send.write_headers(final_response()))),
        Poll::Ready(Ok(()))
    ));
    client.send_datagram(datagram(0, b"C")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0); 3]));
    drop((rx, tx));
    assert!(request.receive.is_exclusive());
    assert!(request.send.is_exclusive());
    assert_eq!(opened.receive.reset_code(), None);
    assert_eq!(opened.send.stopped(), None);
    drop(request);
    assert_eq!(kept(&shared, stream(0)), (None, vec![]));
}

#[test]
fn undecided_datagrams_do_not_change_a_client_response() {
    let (client, server) = memory_layers();
    let shared: Shared = Rc::new(RefCell::new(ConnectionDriver::<Datagrams>::new(
        client,
        Role::Client,
    )));
    let handle = ConnectionHandle::new(shared.clone());
    let Poll::Ready(Ok(mut request)) = poll(pin!(handle.open_request())) else {
        panic!("expected to open");
    };
    let stream_peer = server.accept_bidirectional().unwrap();
    server.send_datagram(datagram(0, b"early")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    for index in [24, 25] {
        stream_peer.send.write(&status_frame(index));
        assert!(matches!(
            poll(pin!(request.receive.next_frame::<RequestStreamFrame<_>>())),
            Poll::Ready(Ok(Some(_)))
        ));
        assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0)]));
    }
    server.send_datagram(datagram(0, b"late")).unwrap();
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0); 2]));
    assert_eq!(stream_peer.receive.reset_code(), None);
    assert_eq!(stream_peer.send.stopped(), None);
}

#[test]
fn undecided_get_denial_and_arrival_meet_in_either_order() {
    use crate::{DatagramReceiveExt as _, DatagramSendExt as _};
    use nitori_sync::IsExclusive;
    for early in [true, false] {
        let (client, shared) = server(Config::default());
        let opened = open_request(&client);
        if early {
            client.send_datagram(datagram(0, b"A")).unwrap();
        }
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        let handle = ConnectionHandle::new(shared.clone());
        let Poll::Ready(Ok(mut request)) = poll(pin!(handle.accept_request())) else {
            panic!("the server accepts the request")
        };
        let head = poll(pin!(request.receive.next_frame::<RequestStreamFrame<_>>()));
        match head {
            Poll::Ready(Ok(Some(_))) => (),
            Poll::Ready(Ok(None)) => panic!("no head"),
            Poll::Ready(Err(e)) => panic!("head error: {e:?}"),
            Poll::Pending => panic!("head pending"),
        }
        let receiver = request.receive.datagram_receiver().unwrap();
        let sender = request.send.datagram_sender().unwrap();
        assert_eq!(
            kept(&shared, stream(0)),
            (Some((0, 0)), if early { vec![stream(0)] } else { vec![] })
        );
        let id = request.receive.id();
        let declaration = if early {
            receiver
                .clone()
                .declare(DatagramDeclaration::WithoutSemantics)
        } else {
            sender
                .clone()
                .declare(DatagramDeclaration::WithoutSemantics)
        };
        declaration.unwrap();
        assert!(!request.receive.is_exclusive());
        assert!(!request.send.is_exclusive());
        if !early {
            client.send_datagram(datagram(0, b"B")).unwrap();
            assert_eq!(settle(&mut shared.borrow_mut()), None);
        }
        assert_eq!(kept(&shared, id), (Some((0, 0)), vec![]));
        assert!(matches!(
            poll(pin!(receiver.receive())),
            Poll::Ready(Err(crate::DatagramUseError::WithoutSemantics { .. }))
        ));
        assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
        assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
        drop((sender, receiver));
        assert!(request.receive.is_exclusive());
        assert!(request.send.is_exclusive());
        // Nothing has attempted a response yet.
        let read = poll(pin!(request.receive.next_frame::<RequestStreamFrame<_>>()));
        assert!(matches!(
            read,
            Poll::Ready(Err(ReadRequestStreamError::DatagramWithoutSemantics))
        ));
        let written = poll(pin!(request.send.write_headers(final_response())));
        assert!(matches!(
            written,
            Poll::Ready(Err(WriteRequestStreamError::DatagramWithoutSemantics))
        ));
        assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
        assert_eq!(opened.receive.read_available(), Vec::<u8>::new());
        assert_eq!(settle(&mut shared.borrow_mut()), None);
    }
}

#[test]
fn undecided_loss_between_dispatch_and_accept_keeps_no_payload_but_still_counts() {
    use crate::DatagramSendExt as _;
    for oversized in [false, true] {
        let config = Config {
            unclaimed: crate::QueueBounds {
                datagrams: core::num::NonZeroUsize::MIN,
                bytes: 1,
            },
            ..Config::default()
        };
        let (client, shared) = server(config);
        let opened = open_request(&client);
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        client
            .send_datagram(datagram(0, if oversized { b"ab" } else { b"" }))
            .unwrap();
        client.send_datagram(datagram(1, b"b")).unwrap();
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        assert_eq!(kept(&shared, stream(0)), (None, vec![stream(1)]));
        let handle = ConnectionHandle::new(shared.clone());
        let Poll::Ready(Ok(mut request)) = poll(pin!(handle.accept_request())) else {
            panic!("the server accepts the request")
        };
        assert!(matches!(
            poll(pin!(request.receive.next_frame::<RequestStreamFrame<_>>())),
            Poll::Ready(Ok(Some(_)))
        ));
        request
            .send
            .datagram_sender()
            .unwrap()
            .declare(DatagramDeclaration::WithoutSemantics)
            .unwrap();
        let written = poll(pin!(request.send.write_headers(final_response())));
        assert!(matches!(
            written,
            Poll::Ready(Err(WriteRequestStreamError::DatagramWithoutSemantics))
        ));
        assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
        drop(request);
        assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
        assert_eq!(kept(&shared, stream(0)), (None, vec![stream(1)]));
    }
}

#[test]
fn undecided_a_detached_datagram_copy_can_deny_before_the_first_response() {
    use crate::{DatagramReceiveExt as _, DatagramSendExt as _};
    for receive_first in [false, true] {
        let (client, shared) = server(Config::default());
        let opened = open_request(&client);
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        let handle = ConnectionHandle::new(shared.clone());
        let Poll::Ready(Ok(request)) = poll(pin!(handle.accept_request())) else {
            panic!("the server accepts the request")
        };
        let mut read = request.receive.split_datagrams().unwrap();
        let mut write = request.send.split_datagrams().unwrap();
        assert!(matches!(
            poll(pin!(read.stream.next_frame::<RequestStreamFrame<_>>())),
            Poll::Ready(Ok(Some(_)))
        ));
        let receiver = read.datagrams.clone();
        let sender = write.datagrams.clone();
        drop((read.datagrams, write.datagrams));
        if receive_first {
            client.send_datagram(datagram(0, b"first")).unwrap();
            assert_eq!(settle(&mut shared.borrow_mut()), None);
            receiver
                .declare(DatagramDeclaration::WithoutSemantics)
                .unwrap();
        } else {
            sender
                .declare(DatagramDeclaration::WithoutSemantics)
                .unwrap();
            assert_eq!(opened.send.stopped(), None);
            assert_eq!(opened.receive.reset_code(), None);
            client.send_datagram(datagram(0, b"last")).unwrap();
            assert_eq!(settle(&mut shared.borrow_mut()), None);
        }
        drop((sender, receiver));
        assert_eq!(opened.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
        assert_eq!(opened.send.stopped(), Some(H3_DATAGRAM_ERROR));
        assert!(matches!(
            poll(pin!(write.stream.write_headers(final_response()))),
            Poll::Ready(Err(WriteRequestStreamError::DatagramWithoutSemantics))
        ));
        assert!(matches!(
            poll(pin!(read.stream.next_frame::<RequestStreamFrame<_>>())),
            Poll::Ready(Err(ReadRequestStreamError::DatagramWithoutSemantics))
        ));
        assert_eq!(opened.receive.read_available(), Vec::<u8>::new());
        assert_eq!(settle(&mut shared.borrow_mut()), None);
    }
}

#[test]
fn undecided_send_and_receive_report_the_missing_declaration_without_moving_anything() {
    use crate::{
        DatagramReceiveExt as _, DatagramSendExt as _, DatagramUseError, SendHttpDatagramError,
    };
    for declare_on_reader in [true, false] {
        let (client, shared) = server(Config::default());
        let _opened = open_request(&client);
        client.send_datagram(datagram(0, b"retained")).unwrap();
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        let handle = ConnectionHandle::new(shared.clone());
        let Poll::Ready(Ok(request)) = poll(pin!(handle.accept_request())) else {
            panic!("the server accepts the request")
        };
        let read = request.receive.split_datagrams().unwrap();
        let write = request.send.split_datagrams().unwrap();
        let rx = read.datagrams.clone();
        let tx = write.datagrams.clone();
        for _ in 0..2 {
            assert_eq!(
                poll(pin!(rx.receive())),
                Poll::Ready(Err(DatagramUseError::Undeclared))
            );
            assert_eq!(
                tx.send(Bytes::new()),
                Err(SendHttpDatagramError::Declaration {
                    source: DatagramUseError::Undeclared
                })
            );
            assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![stream(0)]));
        }
        if declare_on_reader {
            rx.declare(DatagramDeclaration::Use).unwrap();
        } else {
            tx.declare(DatagramDeclaration::Use).unwrap();
        }
        assert_eq!(kept(&shared, stream(0)), (Some((1, 8)), vec![]));
        assert_eq!(
            poll(pin!(read.datagrams.receive())),
            Poll::Ready(Ok(Some(Bytes::from_static(b"retained"))))
        );
        assert_eq!(
            write.datagrams.send(Bytes::new()),
            Err(SendHttpDatagramError::SettingsPending)
        );
        assert_eq!(kept(&shared, stream(0)), (Some((0, 0)), vec![]));
        assert_eq!(
            tx.declare(DatagramDeclaration::WithoutSemantics),
            Err(crate::DatagramDecisionError::Accepted)
        );
    }
}

#[test]
fn a_lower_get_still_reading_its_type_counts_a_datagram_even_after_an_eviction() {
    use crate::{DatagramReceiveExt as _, DatagramSendExt as _};
    for discard in [false, true] {
        let local = Config {
            unclaimed: crate::QueueBounds {
                datagrams: core::num::NonZeroUsize::MIN,
                bytes: 8,
            },
            ..Config::default()
        };
        let (client, shared) = server(local);
        let handle = ConnectionHandle::new(shared.clone());
        let lower = client.open_bidirectional();
        lower.send.write(&[0x40]);
        let _higher = open_request(&client);
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        let Poll::Ready(Ok(higher)) = poll(pin!(handle.accept_request())) else {
            panic!("the higher request is complete")
        };
        assert_eq!(higher.receive.id(), stream(1));
        assert!(poll(pin!(handle.accept_request())).is_pending());
        client.send_datagram(datagram(0, b"a")).unwrap();
        if discard {
            client.send_datagram(datagram(2, b"b")).unwrap();
        }
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        let left = if discard {
            vec![stream(2)]
        } else {
            vec![stream(0)]
        };
        assert_eq!(kept(&shared, stream(0)), (None, left));
        // The first field is now 40 01 instead of 01.
        lower.send.write(GET);
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        let Poll::Ready(Ok(mut request)) = poll(pin!(handle.accept_request())) else {
            panic!("the lower GET is complete")
        };
        assert_eq!(request.receive.id(), stream(0));
        assert!(matches!(
            poll(pin!(request.receive.next_frame::<RequestStreamFrame<_>>())),
            Poll::Ready(Ok(Some(_)))
        ));
        let rx = request.receive.datagram_receiver().unwrap();
        assert!(matches!(
            poll(pin!(rx.receive())),
            Poll::Ready(Err(crate::DatagramUseError::Undeclared))
        ));
        request
            .send
            .datagram_sender()
            .unwrap()
            .declare(DatagramDeclaration::WithoutSemantics)
            .unwrap();
        assert!(matches!(
            poll(pin!(request.send.write_headers(final_response()))),
            Poll::Ready(Err(WriteRequestStreamError::DatagramWithoutSemantics))
        ));
        assert_eq!(lower.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
        drop(request);
        assert_eq!(lower.send.stopped(), Some(H3_DATAGRAM_ERROR));
        assert_eq!(
            kept(&shared, stream(0)).1,
            if discard { vec![stream(2)] } else { vec![] }
        );
        assert_eq!(settle(&mut shared.borrow_mut()), None);
    }
}

#[test]
fn a_non_request_gives_back_an_eviction_mark_and_unclaimed_capacity() {
    use hatate_wire::frame::GoawayId;
    for refused_before_read in [true, false] {
        let (client, shared) = server(Config {
            unclaimed: crate::QueueBounds {
                datagrams: core::num::NonZeroUsize::MIN,
                bytes: 3,
            },
            ..Config::default()
        });
        let handle = ConnectionHandle::new(shared.clone());
        if refused_before_read {
            handle.send_goaway(GoawayId::new(VarInt::ZERO)).unwrap();
        }
        let lower = client.open_bidirectional();
        if !refused_before_read {
            lower.send.write(&[0x40]);
        }
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        client.send_datagram(datagram(0, b"wide")).unwrap();
        client.send_datagram(datagram(0, b"abc")).unwrap();
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        let lost = || {
            shared
                .borrow_mut()
                .lend::<Ref<StreamDatagrams<MemoryLayer>>, _>(|dg| dg.lost_count())
                .unwrap()
        };
        assert_eq!(lost(), usize::from(!refused_before_read));
        if !refused_before_read {
            assert_eq!(kept(&shared, stream(0)), (None, vec![stream(0)]));
            // Completing the unknown frame (Length = 0) followed by FIN ends
            // the stream as an incomplete request. A truncated type followed
            // by FIN would end the connection.
            lower.send.write(&[0x10, 0x00]);
            lower.send.end();
            assert_eq!(settle(&mut shared.borrow_mut()), None);
            assert_eq!(
                lower.receive.reset_code(),
                Some(hatate_wire::error_code::ErrorCode::H3_REQUEST_INCOMPLETE)
            );
        }
        assert_eq!(lost(), 0);
        assert_eq!(kept(&shared, stream(0)), (None, vec![]));
        client.send_datagram(datagram(0, b"z")).unwrap();
        assert_eq!(settle(&mut shared.borrow_mut()), None);
        assert_eq!(kept(&shared, stream(0)), (None, vec![]));
    }
}

#[test]
fn sharing_datagrams_and_releasing_nonfinal_handles_does_not_enter_the_driver() {
    use crate::{DatagramReceiveExt as _, DatagramSendExt as _};
    let (client, shared) = server(Config::default());
    let _source = open_request(&client);
    assert_eq!(settle(&mut shared.borrow_mut()), None);
    let handle = ConnectionHandle::new(shared.clone());
    let Poll::Ready(Ok(request)) = poll(pin!(handle.accept_request())) else {
        panic!("expected a request");
    };
    let receiver = request.receive.datagram_receiver().unwrap();
    let sender = request.send.datagram_sender().unwrap();
    let receive = {
        let _borrow = shared.borrow_mut();
        let receive = receiver.clone();
        drop(receiver);
        drop(sender.clone());
        drop(sender);
        receive
    };
    receive.declare(DatagramDeclaration::Use).unwrap();
    drop(request);
    assert_eq!(poll(pin!(receive.receive())), Poll::Ready(Ok(None)));
    drop(receive);
}
