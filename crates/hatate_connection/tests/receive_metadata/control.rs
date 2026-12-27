//! The control stream keeps the encodings of accepted fields across teardown.
use super::{MarkedLayer, Marks, Shared, poll_once};
use hatate_connection::{
    ConnectionDriver, ConnectionHandle, SharedConnectionDriver, error::ConnectionEnd,
    test_support::memory_layers,
};
use hatate_wire::{Role, error_code::ErrorCode, settings::MaxFieldSectionSize};
use nitori_io::Value;
use sakuya_var_int::{VarInt, VarIntField};
use std::{cell::RefCell, rc::Rc, task::Poll};

fn field<T: Copy + Into<VarInt> + TryFrom<VarInt>>(
    received: &Value<VarIntField<T>, Marks>,
    value: u32,
    wire: &[u8],
) {
    let number: VarInt = received.value.get().into();
    assert_eq!(number, VarInt::from_u32(value));
    assert_eq!(received.value.encoded_len(), wire.len());
    assert_eq!(received.metadata.0, wire);
}

fn check_latest(handle: &ConnectionHandle<Shared>, role: Role) {
    handle.with_peer_control(|control| {
        let settings = control.settings.unwrap();
        field(settings.header.type_field(), 4, &[0x40, 4]);
        field(settings.header.length_field(), 20, &[0x80, 0, 0, 20]);
        let [blocked, maximum, capacity] = settings.parameters.as_slice() else {
            panic!("expected only the three known settings in wire order")
        };
        field(&blocked.identifier, 7, &[0x40, 7]);
        field(&blocked.value, 3, &[0x80, 0, 0, 3]);
        field(&maximum.identifier, 6, &[0x80, 0, 0, 6]);
        field(&maximum.value, 37, &[0x40, 37]);
        field(&capacity.identifier, 1, &[0x40, 1]);
        field(&capacity.value, 16, &[0x40, 16]);

        let goaway = control.goaway.unwrap();
        field(goaway.header.type_field(), 7, &[0x80, 0, 0, 7]);
        field(goaway.header.length_field(), 2, &[0x40, 2]);
        field(&goaway.id, 4, &[0x40, 4]);
        match role {
            Role::Client => assert!(control.max_push_id.is_none()),
            Role::Server => {
                let push = control.max_push_id.unwrap();
                field(push.header.type_field(), 13, &[0x40, 13]);
                field(push.header.length_field(), 4, &[0x80, 0, 0, 4]);
                field(&push.id, 11, &[0x80, 0, 0, 11]);
            }
        }
    });

    // The existing queries borrow the connection separately.
    assert_eq!(handle.peer_goaway().unwrap().get().get(), 4);
    assert_eq!(
        handle.peer_max_push_id().map(|id| id.get().get()),
        (role == Role::Server).then_some(11)
    );
    assert_eq!(
        handle
            .peer_qpack_blocked_streams()
            .unwrap()
            .value()
            .get()
            .get(),
        3
    );
    assert_eq!(
        handle
            .peer_qpack_max_table_capacity()
            .unwrap()
            .value()
            .get()
            .get(),
        16
    );
    assert_eq!(
        handle.with_peer_settings(|settings| {
            settings
                .find::<MaxFieldSectionSize>()
                .unwrap()
                .value()
                .get()
                .get()
        }),
        Some(37)
    );
}

#[test]
fn control_fields_keep_their_own_bytes_and_only_the_latest_ids() {
    for role in [Role::Server, Role::Client] {
        let (client, server) = memory_layers();
        let (layer, peer) = match role {
            Role::Server => (server, client),
            Role::Client => (client, server),
        };
        let shared: Shared = Rc::new(RefCell::new(ConnectionDriver::new(
            MarkedLayer(layer),
            role,
        )));
        let handle = ConnectionHandle::new(shared.clone());
        let mut driver = SharedConnectionDriver::new(shared);
        let stream = peer.open_unidirectional();
        let mut send = |wire: &[u8]| {
            for &byte in wire {
                stream.write(&[byte]);
                assert!(poll_once(&mut driver).is_pending());
            }
        };
        // Control stream and SETTINGS. Repeat the unknown 0x2a with
        // different values, splitting the last known parameter mid-value.
        send(&[
            0, 0x40, 4, 0x80, 0, 0, 20, 0x40, 7, 0x80, 0, 0, 3, 0x2a, 8, 0x80, 0, 0, 6, 0x40, 37,
            0x2a, 9, 0x40, 1, 0x40,
        ]);
        handle.with_peer_control(|control| {
            assert!(control.settings.is_none());
            assert!(control.goaway.is_none());
            assert!(control.max_push_id.is_none());
        });
        send(&[16]);
        assert!(handle.peer_settings_received());
        if role == Role::Server {
            // Only clients send MAX_PUSH_ID. The previous ID remains
            // visible until the last byte of its replacement arrives.
            send(&[13, 1, 9, 0x40, 13, 0x80, 0, 0, 4, 0x80, 0, 0]);
            handle.with_peer_control(|control| {
                field(&control.max_push_id.unwrap().id, 9, &[9]);
            });
            send(&[11]);
        }
        send(&[7, 1, 8, 0x80, 0, 0, 7, 0x40, 2, 0x40]);
        handle.with_peer_control(|control| {
            field(&control.goaway.unwrap().id, 8, &[8]);
        });
        send(&[4]);
        check_latest(&handle, role);

        let code = ErrorCode::H3_NO_ERROR;
        handle.close(code).unwrap();
        let end = (0..30).find_map(|_| match poll_once(&mut driver) {
            Poll::Pending => None,
            Poll::Ready(end) => Some(end),
        });
        assert_eq!(end, Some(ConnectionEnd::Closed { code }));
        check_latest(&handle, role);
    }
}
