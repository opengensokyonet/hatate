//! A part that claims no stream still contributes to the frame registry.
use super::{
    End, ErrorCode, ErrorCodeOf, Http, LayerChoices, MemoryLayer, OnReceiver, RequestStreamFrame,
    Role, VarInt, complete, list, memory_layers, pin, poll, settle, silent::FrameOnly,
    wire_connect,
};
use hatate_connection::{ReadRequestStreamError, test_support::MemorySendStream};
use hatate_connection_extended_connect::Headers;
use hatate_wire::{
    frame::{
        codec::UnexpectedFrameTypeError,
        set::{FrameKind, FramePart, FramePartOn},
    },
    registry::{ClaimedValue, ClaimedValues},
    stream::kind::{ControlStreamKind, PushStreamKind, RequestStreamKind},
};
use nitori_driver::{id::Numbered, nitori_hetero::sum::Sum0};
use std::future::Future;

const TYPE: VarInt = VarInt::from_u32(0x2a);

#[derive(Clone, Copy, Numbered)]
pub struct ControlOnly;

impl ClaimedValue for ControlOnly {
    fn value(self) -> VarInt {
        TYPE
    }

    fn of(value: VarInt) -> Option<Self> {
        (value == TYPE).then_some(Self)
    }
}

impl FrameKind for ControlOnly {
    fn receivable_by(self, _: Role) -> bool {
        true
    }
}

impl FramePart for FrameOnly {
    const FRAME_TYPES: &'static ClaimedValues = &ClaimedValues::new(&[TYPE..=TYPE]);
}

impl FramePartOn<ControlStreamKind> for FrameOnly {
    type FrameType = ControlOnly;
}

impl FramePartOn<RequestStreamKind> for FrameOnly {
    type FrameType = Sum0;
}

impl FramePartOn<PushStreamKind> for FrameOnly {
    type FrameType = Sum0;
}

struct WithControlFrame;
hatate_connection::composition!(
    impl for WithControlFrame: LayerChoices<MemoryLayer>,
    [Http, FrameOnly, hatate_connection_extended_connect::Part]
);

// The nonminimal Length is one. The reader must reject the frame after
// the last byte of Length, before we send any payload.
fn misplaced<T, E>(send: &MemorySendStream, read: impl Future<Output = Result<T, E>>) -> E {
    let mut read = pin!(read);
    send.write(&[0x2a]);
    assert!(poll(read.as_mut()).is_pending());
    send.write(&[0x40]);
    assert!(poll(read.as_mut()).is_pending());
    send.write(&[1]);
    let std::task::Poll::Ready(Err(error)) = poll(read) else {
        panic!("expected rejection on completing Length")
    };
    error
}

#[test]
fn a_control_only_frame_is_rejected_on_both_released_and_managed_requests() {
    let (c, s) = memory_layers();
    let client = End::<WithControlFrame>::new(
        c,
        Role::Client,
        hatate_connection::protocol::PartLocals(list![
            (),
            (),
            hatate_connection_extended_connect::Settings::enabled()
        ]),
    );
    let server = End::<WithControlFrame>::new(
        s,
        Role::Server,
        hatate_connection::protocol::PartLocals(list![
            (),
            (),
            hatate_connection_extended_connect::Settings::enabled()
        ]),
    );
    let ends = [&client, &server];
    complete(&ends, client.handle.peer_settings(|_| ())).unwrap();
    let request = || {
        let raw = client.layer.open_bidirectional();
        raw.send.write(&wire_connect());
        let mut stream = complete(&ends, server.handle.accept_request()).unwrap();
        assert!(matches!(
            complete(
                &ends,
                stream
                    .receive
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Headers>()
            ),
            Ok(Some(RequestStreamFrame::Headers(_)))
        ));
        (raw, stream)
    };

    let (raw, stream) = request();
    let hatate_connection::ReleasedReceiveStream::Frames(mut frames) = stream
        .receive
        .take::<hatate_connection::Http>()
        .value
        .into_stream()
        .unwrap()
    else {
        panic!("expected a classified request")
    };
    let error = misplaced(&raw.send, frames.next_known_frame::<OnReceiver, _>());
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
    assert_eq!(server.layer.closed(), None);

    let (raw, mut stream) = request();
    let error = misplaced(
        &raw.send,
        stream
            .receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    assert!(matches!(
        error,
        ReadRequestStreamError::UnexpectedFrameType {
            source: UnexpectedFrameTypeError::NotAllowedOnStream { frame_type: TYPE }
        }
    ));
    settle(&client, &server);
    assert_eq!(
        server.layer.closed(),
        Some((true, ErrorCode::H3_FRAME_UNEXPECTED))
    );
}
