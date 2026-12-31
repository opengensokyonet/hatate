use super::*;
use crate::flow::{Limits, Signal};
use alloc::rc::Rc;
use core::{cell::RefCell, pin::pin};
use hatate_connection::{
    ConnectionConfig, ConnectionCore, ConnectionDriver, Http, LayerChoices,
    protocol::RequestAbortHandle,
    quic::{LocalFinalSize, StreamDirection},
    test_support::{MemoryLayer, memory_layers},
};
use hatate_wire::Role;
use nitori_driver::nitori_hetero::list::list;

struct Host;
hatate_connection::composition!(
    impl for Host: LayerChoices<MemoryLayer>,
    [Http,hatate_connection_extended_connect::Part,hatate_connection_datagram::Part,crate::Part]
);

#[test]
fn refused_partial_header_returns_the_slot_even_when_final_size_was_ready_first() {
    let (client, _server) = memory_layers();
    let shared = Rc::new(RefCell::new(
        ConnectionCore::<Host>::with_settings(
            client.clone(),
            Role::Client,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                hatate_connection_extended_connect::Settings::enabled(),
                hatate_connection_datagram::Config::enabled(),
                crate::Config::enabled()
            ]),
        )
        .unwrap(),
    ));
    let mut driver = ConnectionDriver::new(shared.clone()).unwrap();
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut driver).poll(cx).is_pending());
    let session = SessionAddress {
        connection: ConnectionHandle::new(shared).unwrap(),
        session: StreamId::new(VarInt::ZERO),
        resets: StreamResets::Reliable,
    };
    lend_sessions(&session.connection, |loan| {
        let ConnectionLoan::Live(s) = loan else {
            panic!("live connection")
        };
        let limits = Limits([1, 0, 4]);
        s.streams.local = limits;
        s.streams
            .configure(session.session, limits, &mut Signal::default());
        s.declare(
            session.session,
            RequestAbortHandle::for_test(),
            session.resets,
        )
        .unwrap();
    });

    client.limit_next_write(1);
    let Poll::Ready(Ok(first)) = pin!(session.open_unidirectional_with(())).poll(cx) else {
        panic!("first open")
    };
    let direction = StreamDirection::Unidirectional;
    assert!(!session.can_open(direction).unwrap());
    let mut transport = first.io.clone();
    transport.reset(ErrorCode::H3_INTERNAL_ERROR);
    assert_eq!(
        transport.poll_final_size(cx),
        Poll::Ready(Ok(VarInt::from_u32(1)))
    );
    // Force settlement before the connection's next poll of the header.
    let outer = alloc::sync::Arc::new(cx.waker().clone());
    session
        .on(|b| {
            assert!(matches!(
                b.live.header_state(first.id()),
                HeaderState::Waits
            ));
            b.live.drive_flow(&outer).unwrap();
        })
        .unwrap();
    let mut wait = pin!(session.wait_for_credit(direction));
    assert!(wait.as_mut().poll(cx).is_pending());
    assert!(Pin::new(&mut driver).poll(cx).is_pending());
    assert!(matches!(wait.as_mut().poll(cx), Poll::Ready(Ok(()))));
    let Poll::Ready(Ok(_second)) = pin!(session.open_unidirectional_with(())).poll(cx) else {
        panic!("refused header leaked its slot")
    };
    assert!(!session.can_open(direction).unwrap());
}
