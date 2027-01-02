//! Route peer streams to the established session or the HTTP request queue.
mod common;
#[path = "route/frame_only.rs"]
mod frame_only;

use common::{
    CLIENT_CONTROL, End, Locals, NoWt, Wt, complete, default_pair, establish, get, poll,
    request_streams, settle, wire_connect,
};
use hatate_connection::{
    ConnectionComposition, Http, LayerChoices, ReleasedReceiveStream, RequestStreamFrame,
    driver_declarations::{PeerUnidirectional, RequestStream},
    quic::{StreamId, StreamIdentity as _},
    test_support::{MemoryLayer, memory_layers},
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{Receive, Session, WebTransportConnection};
use hatate_wire::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf},
    frame::GoawayId,
};
use hatate_wire_web_transport::{StreamErrorCode, StreamStart, WT_SESSION_GONE};
use nitori_call::OnReceiver;
use nitori_driver::{nitori_hetero::list::list, structure::NodeKind};
use nitori_io::prelude::*;
use sakuya_var_int::{VarInt, VarIntWidth};
use std::{collections::BTreeMap, pin::pin, task::Poll};

// The first CONNECT has ID zero. Use a non-minimal encoding for it and
// for the unidirectional stream type so the handoff must retain widths.
fn expect_payload<S: WebTransportConnection<Choices = LayerChoices<MemoryLayer>>>(
    received: &mut Receive<S>,
    id: StreamId,
    signal: StreamStart,
    expected: u8,
) {
    assert_eq!(received.id(), id);
    let header = received.header().unwrap();
    assert_eq!(header.signal.value.get().value(), signal.value());
    let width = match signal {
        StreamStart::Unidirectional => VarIntWidth::Four,
        StreamStart::Bidirectional => VarIntWidth::Two,
    };
    assert_eq!(header.signal.value.width(), width);
    assert_eq!(header.session.value.get().get(), VarInt::ZERO);
    assert_eq!(header.session.value.width(), VarIntWidth::Two);
    let mut byte = [0];
    assert!(matches!(
        poll(pin!(received.read_exact_unpin(&mut byte.as_mut_slice(), 1))),
        Poll::Ready(Ok(_))
    ));
    assert_eq!(byte, [expected]);
}

#[test]
fn four_classes_wait_for_their_own_header_without_blocking_http() {
    for from_client in [true, false] {
        let (c, s) = default_pair();
        let sessions = establish(&c, &s, "/session");
        let (sender, streams) = if from_client {
            (&c, sessions.server_session.session.clone())
        } else {
            (&s, sessions.client_session.session.clone())
        };
        let bi = sender.layer.open_bidirectional();
        let uni = sender.layer.open_unidirectional();
        uni.write(&[0x80, 0, 0, 0x54, 0x40]);
        bi.send.write(&[0x40, 0x41, 0x40]);
        settle(&c, &s);
        let mut accept_uni = pin!(streams.accept_unidirectional());
        let mut accept_bi = pin!(streams.accept_bidirectional());
        assert!(poll(accept_uni.as_mut()).is_pending());
        assert!(poll(accept_bi.as_mut()).is_pending());
        assert_eq!(uni.stopped(), None);
        assert_eq!(bi.send.stopped(), None);
        assert_eq!(bi.receive.reset_code(), None);
        let _http = request_streams(&c, &s, get());
        uni.write(&[0, 0x31]);
        let mut read = complete(&[&c, &s], accept_uni).unwrap();
        expect_payload(
            &mut read,
            uni.stream_id(),
            StreamStart::Unidirectional,
            0x31,
        );
        assert!(poll(accept_bi.as_mut()).is_pending());
        bi.send.write(&[0, 0x32]);
        let mut pair = complete(&[&c, &s], accept_bi).unwrap();
        assert_eq!(pair.send.id(), bi.send.stream_id());
        expect_payload(
            &mut pair.receive,
            bi.send.stream_id(),
            StreamStart::Bidirectional,
            0x32,
        );
        assert!(poll(pin!(streams.accept_unidirectional())).is_pending());
        assert!(poll(pin!(streams.accept_bidirectional())).is_pending());
        assert!(poll(pin!(s.handle.accept_request())).is_pending());
        assert_eq!(uni.stopped(), None);
        assert_eq!(bi.send.stopped(), None);
        assert_eq!(bi.receive.reset_code(), None);

        // Ending the session releases both live streams with the protocol code.
        if from_client {
            pin!(sessions.server_session).writer.finish().unwrap();
        } else {
            pin!(sessions.client_session).writer.finish().unwrap();
        }
        assert_eq!(uni.stopped(), Some(WT_SESSION_GONE));
        assert_eq!(bi.send.stopped(), Some(WT_SESSION_GONE));
        let reset = bi.receive.reset_code().unwrap();
        assert_eq!(reset, WT_SESSION_GONE);
        assert_eq!(StreamErrorCode::of(reset), None);
        assert_eq!(sender.layer.closed(), None);
    }
}

#[test]
fn invalid_session_ids_close_the_connection_on_every_class() {
    for server in [false, true] {
        for bi in [false, true] {
            let (c, s) = default_pair();
            settle(&c, &s);
            let peer = if server { &s } else { &c };
            if bi {
                peer.layer.open_bidirectional().send.write(&[0x40, 0x41, 1]);
            } else {
                peer.layer.open_unidirectional().write(&[0x40, 0x54, 2]);
            }
            settle(&c, &s);
            assert_eq!(peer.layer.closed(), Some((false, ErrorCode::H3_ID_ERROR)));
        }
    }
}

#[test]
fn misplaced_signal_after_a_reserved_frame_is_rejected_without_reading_a_length() {
    let bytes = [0x21, 0, 0x40, 0x41, 0];
    for server in [false, true] {
        for input in [&bytes[..4], &bytes[..]] {
            let (c, s) = default_pair();
            settle(&c, &s);
            let peer = if server { &s } else { &c };
            peer.layer.open_bidirectional().send.write(input);
            settle(&c, &s);
            assert_eq!(
                peer.layer.closed(),
                Some((false, ErrorCode::H3_FRAME_UNEXPECTED))
            );
        }
    }
}

#[test]
fn misplaced_signal_after_an_unknown_frame_is_rejected_without_reading_a_length() {
    let bytes = [0x2a, 1, b'a', 0x40, 0x41, 0];
    for input in [&bytes[..5], &bytes[..]] {
        let (c, s) = default_pair();
        settle(&c, &s);
        c.layer.open_bidirectional().send.write(input);
        settle(&c, &s);
        assert_eq!(
            c.layer.closed(),
            Some((false, ErrorCode::H3_FRAME_UNEXPECTED))
        );
    }
}

#[test]
fn without_wt_a_client_stream_starting_with_0x41_skips_it_as_an_unknown_frame() {
    let (cl, sl) = memory_layers();
    let s = End::<NoWt>::new(
        sl,
        Role::Server,
        hatate_connection::protocol::PartLocals(list![
            (),
            hatate_connection_extended_connect::Settings::enabled(),
            hatate_connection_datagram::Config::enabled()
        ]),
    );
    let raw = cl.open_bidirectional();
    raw.send.write(&[0x40, 0x41, 2, b'w', b't']);
    raw.send.write(&wire_connect());
    let mut request = complete(&[&s], s.handle.accept_request()).unwrap();
    assert_eq!(request.receive.id(), raw.send.stream_id());
    assert!(matches!(
        complete(
            &[&s],
            request
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    let incomplete = cl.open_bidirectional();
    incomplete.send.write(&[0x40, 0x41, 1, b'a']);
    incomplete.send.end();
    s.poll_driver();
    assert_eq!(
        incomplete.receive.reset_code(),
        Some(ErrorCode::H3_REQUEST_INCOMPLETE)
    );
    assert_eq!(s.layer.closed(), None);
}

#[test]
fn unknown_server_stream_remains_an_error() {
    let (c, s) = default_pair();
    settle(&c, &s);
    let stream = s.layer.open_bidirectional();
    settle(&c, &s);
    assert_eq!(c.layer.closed(), None);
    stream.send.write(&[0x10]);
    settle(&c, &s);
    assert_eq!(
        c.layer.closed(),
        Some((true, ErrorCode::H3_STREAM_CREATION_ERROR))
    );
}

#[test]
fn without_wt_the_client_rejects_even_an_empty_server_stream() {
    let (cl, sl) = memory_layers();
    let c = End::<NoWt>::new(
        cl,
        Role::Client,
        hatate_connection::protocol::PartLocals(list![
            (),
            hatate_connection_extended_connect::Settings::enabled(),
            hatate_connection_datagram::Config::enabled()
        ]),
    );
    let _empty = sl.open_bidirectional();
    c.poll_driver();
    assert_eq!(
        c.layer.closed(),
        Some((true, ErrorCode::H3_STREAM_CREATION_ERROR))
    );
}

#[test]
fn a_wt_signal_is_invalid_on_a_control_stream() {
    let (cl, sl) = memory_layers();
    let s = End::<Wt>::new(sl, Role::Server, Locals::default().list());
    let ctrl = cl.open_unidirectional();
    ctrl.write(&CLIENT_CONTROL);
    ctrl.write(&[0x40, 0x41]);
    s.poll_driver();
    assert_eq!(
        s.layer.closed(),
        Some((true, ErrorCode::H3_FRAME_UNEXPECTED))
    );
}

#[test]
fn goaway_keeps_the_request_gate_after_classification() {
    let (c, s) = default_pair();
    let sessions = establish(&c, &s, "/session");
    let streams = sessions.server_session.session.clone();
    let slow = c.layer.open_bidirectional();
    slow.send.write(&[0x40]);
    settle(&c, &s);
    s.handle
        .send_goaway(GoawayId::new(slow.send.stream_id().get()))
        .unwrap();
    let request = c.layer.open_bidirectional();
    request.send.write(&wire_connect());
    slow.send.write(&[0x41, 0x40, 0, 0x33]);
    settle(&c, &s);
    let mut accepted = complete(&[&c, &s], streams.accept_bidirectional()).unwrap();
    expect_payload(
        &mut accepted.receive,
        slow.send.stream_id(),
        StreamStart::Bidirectional,
        0x33,
    );
    assert_eq!(accepted.send.id(), slow.send.stream_id());
    assert_eq!(slow.send.stopped(), None);
    assert_eq!(request.send.stopped(), Some(ErrorCode::H3_REQUEST_REJECTED));
    assert_eq!(c.layer.closed(), None);
}

#[test]
fn a_released_http_stream_still_uses_the_original_parts() {
    let (c, s) = default_pair();
    settle(&c, &s);
    let raw = c.layer.open_bidirectional();
    raw.send.write(&wire_connect());
    let request = complete(&[&c, &s], s.handle.accept_request()).unwrap();
    let ReleasedReceiveStream::Frames(mut frames) = request
        .receive
        .take::<hatate_connection::Http>()
        .value
        .into_stream()
        .unwrap()
    else {
        panic!("expected the classified request's frames")
    };
    raw.send.write(&[0x40, 0x41]);
    let got = complete(&[&c, &s], frames.next_known_frame::<OnReceiver, _>());
    let Err(error) = got else {
        panic!("expected the released stream to reject the signal")
    };
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_UNEXPECTED));
    assert_eq!(c.layer.closed(), None);
}

#[test]
fn queued_arrivals_in_both_directions_are_all_delivered_before_node_removal() {
    let (c, s) = default_pair();
    let sessions = establish(&c, &s, "/session");
    let mut batches = [
        (&c, sessions.server_session.session.clone(), BTreeMap::new()),
        (&s, sessions.client_session.session.clone(), BTreeMap::new()),
    ];
    for (sender, _, opened) in &mut batches {
        for n in 0..24 {
            let uni = sender.layer.open_unidirectional();
            let bi = sender.layer.open_bidirectional();
            uni.write(&[0x80, 0, 0, 0x54, 0x40, 0, n]);
            bi.send.write(&[0x40, 0x41, 0x40, 0, n]);
            opened.insert(uni.stream_id(), (uni, n));
            opened.insert(bi.send.stream_id(), (bi.send, n));
        }
    }
    settle(&c, &s);
    for (_, streams, mut opened) in batches {
        for _ in 0..24 {
            let mut uni = complete(&[&c, &s], streams.accept_unidirectional()).unwrap();
            let mut bi = complete(&[&c, &s], streams.accept_bidirectional()).unwrap();
            let (sender, n) = opened.remove(&uni.id()).unwrap();
            expect_payload(&mut uni, sender.stream_id(), StreamStart::Unidirectional, n);
            let (sender, n) = opened.remove(&bi.send.id()).unwrap();
            expect_payload(
                &mut bi.receive,
                sender.stream_id(),
                StreamStart::Bidirectional,
                n,
            );
        }
        assert!(poll(pin!(streams.accept_unidirectional())).is_pending());
        assert!(poll(pin!(streams.accept_bidirectional())).is_pending());
        assert!(opened.is_empty());
    }
    assert_eq!(c.layer.closed(), None);
}

#[test]
fn accept_follows_header_completion_even_when_stream_ids_are_out_of_order() {
    let (c, s) = default_pair();
    let sessions = establish(&c, &s, "/session");
    let streams = sessions.server_session.session.clone();
    let slow = c.layer.open_bidirectional();
    slow.send.write(&[0x40, 0x41, 0x40]);
    let fast = c.layer.open_bidirectional();
    fast.send.write(&[0x40, 0x41, 0x40, 0, 0x35]);
    settle(&c, &s);
    slow.send.write(&[0, 0x34]);
    settle(&c, &s);
    for (peer, value) in [(fast, 0x35), (slow, 0x34)] {
        let mut accepted = complete(&[&c, &s], streams.accept_bidirectional()).unwrap();
        expect_payload(
            &mut accepted.receive,
            peer.send.stream_id(),
            StreamStart::Bidirectional,
            value,
        );
    }
    assert!(poll(pin!(streams.accept_bidirectional())).is_pending());
}

#[test]
fn a_signal_in_a_later_http_frame_is_rejected_without_waiting_for_its_length() {
    let (c, s) = default_pair();
    settle(&c, &s);
    let raw = c.layer.open_bidirectional();
    raw.send.write(&wire_connect());
    let mut stream = complete(&[&c, &s], s.handle.accept_request()).unwrap();
    assert!(matches!(
        complete(
            &[&c, &s],
            stream
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    raw.send.write(&[0x40, 0x41]);
    assert!(
        complete(
            &[&c, &s],
            stream
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        )
        .is_err()
    );
    settle(&c, &s);
    assert_eq!(
        s.layer.closed(),
        Some((true, ErrorCode::H3_FRAME_UNEXPECTED))
    );
}

#[test]
fn a_session_id_truncated_by_the_peer_cancels_the_stream_only() {
    for server in [false, true] {
        let (c, s) = default_pair();
        settle(&c, &s);
        let peer = if server { &s } else { &c };
        let uni = peer.layer.open_unidirectional();
        uni.write(&[0x80, 0, 0, 0x54, 0x40]);
        uni.end();
        let bi = peer.layer.open_bidirectional();
        bi.send.write(&[0x40, 0x41, 0x40]);
        bi.send.end();
        settle(&c, &s);
        assert_eq!(peer.layer.closed(), None);
        assert_eq!(
            bi.receive.reset_code(),
            Some(ErrorCode::H3_STREAM_CREATION_ERROR)
        );
        assert_eq!(bi.receive.reliable_size(), Some(VarInt::ZERO));
        let _http = request_streams(&c, &s, get());
    }
}

#[test]
fn only_compositions_with_stream_arrivals_need_space_for_delivery() {
    fn sizes<T: ConnectionComposition>() -> (usize, usize) {
        (
            size_of::<<PeerUnidirectional<T> as NodeKind>::Request>(),
            size_of::<<RequestStream<T> as NodeKind>::Request>(),
        )
    }
    let plain = sizes::<LayerChoices<MemoryLayer>>();
    let extensions = sizes::<NoWt>();
    let wt = sizes::<Wt>();
    assert_eq!(plain, (0, 0));
    assert_eq!(extensions, (0, 0));
    assert!(wt.0 > 0 && wt.1 > 0);
}

// This part occupies a slot in the stream list but never claims a stream.
mod silent {
    use hatate_connection::{
        ConnectionChoices, ConnectionComposition,
        protocol::{
            Part, PartKeeps, PartStart, TrackRequestStreams,
            stream_ends::PartStreamEnds,
            streams::{Class, Receive, StreamExtension},
        },
        quic::QuicLayer,
    };
    use hatate_wire::{
        Role,
        frame::set::{FramePart, FramePartOn},
        registry::ClaimedValues,
        settings::set::{SettingList, SettingsPart},
        stream::{
            class::StreamClass,
            kind::StreamKind,
            part::{StreamPart, StreamVerdict},
        },
        stream_type::StreamTypePart,
    };
    use nitori_call::ReceiverAccess;
    use nitori_driver::{
        id::Numbered,
        nitori_hetero::{list::List0, sum::Sum0},
    };
    use nitori_io::{Combine, Read, Value};
    use sakuya_var_int::{VarInt, VarIntField};

    /// Selects a part that claims no frame types.
    #[derive(Numbered)]
    pub struct Empty;
    /// A protocol part whose frame claims depend on `F`.
    #[derive(Numbered)]
    pub struct Marker<F = Empty>(core::marker::PhantomData<F>);

    /// A part that claims a control frame without claiming a stream.
    pub type FrameOnly = Marker<super::frame_only::ControlOnly>;
    pub use crate::__marker_part_entry as FrameOnly;

    impl<F> SettingsPart for Marker<F> {
        type Settings = List0;
    }

    impl FramePart for Marker {
        const FRAME_TYPES: &'static ClaimedValues = &ClaimedValues::NONE;
    }

    impl<K: StreamKind> FramePartOn<K> for Marker {
        type FrameType = Sum0;
    }

    impl<F> hatate_wire::error_code::ErrorCodePart for Marker<F> {
        const ERROR_CODES: &'static ClaimedValues = &ClaimedValues::NONE;
    }

    impl<F> StreamTypePart for Marker<F> {
        const STREAM_TYPES: &'static ClaimedValues = &ClaimedValues::NONE;
    }

    impl<C: StreamClass, L, F> StreamPart<C, L> for Marker<F> {
        type Claimed = Sum0;
        type Rejection = !;
        type Stream<I, M> = Sum0;
        type ReadError<E> = !;

        fn map_stream_io<I, U, M>(stream: Sum0, _: impl FnOnce(I) -> U) -> Sum0 {
            match stream {}
        }

        fn judge(_: VarInt, _: bool) -> StreamVerdict<Sum0, !> {
            StreamVerdict::NotClaimed
        }

        type Reading<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone> =
            core::future::Ready<Result<Sum0, !>>;

        fn read<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>(
            claimed: Sum0,
            _: Value<VarIntField<VarInt>, M>,
            _: I,
        ) -> Self::Reading<I, M> {
            match claimed {}
        }
    }

    impl<C: ConnectionChoices, P, F> Part<C, P> for Marker<F> {
        type Output = P;
    }

    impl<T: ConnectionComposition, F> TrackRequestStreams<T> for Marker<F> {}
    impl<T: ConnectionComposition, F> PartKeeps<T> for Marker<F> {}
    impl<T: ConnectionComposition, F> PartStreamEnds<T> for Marker<F> where Marker<F>: Numbered {}

    impl<F> PartStart for Marker<F> {
        type Wire = Self;
        type Local = ();

        fn local_slots((): (), _: Role) -> <List0 as SettingList>::Slots {
            <List0 as SettingList>::empty()
        }
    }

    impl<Y: QuicLayer, F> StreamExtension<Y> for Marker<F> {
        type Item = Sum0;
        const BIDIRECTIONAL: bool = false;
    }

    impl<Y: QuicLayer, C: Class, L, F> Receive<Y, C, L> for Marker<F> {
        fn receive(stream: Sum0, _: C::Other<Y>) -> Sum0 {
            match stream {}
        }
    }

    /// Registers the marker in a connection composition without adding a driver part.
    #[macro_export]
    macro_rules! __marker_part_entry {
        ([$($next:tt)+] [$($state:tt)*]) => {
            $($next)+! { $($state)* [ext {} []] }
        };
    }
    pub use crate::__marker_part_entry as Marker;
}

struct More;
hatate_connection::composition!(
    impl for More: LayerChoices<MemoryLayer>,
    [
        Http,
        silent::Marker,
        hatate_connection_extended_connect::Part,
        hatate_connection_web_transport::Part,
        hatate_connection_datagram::Part,
    ]
);

#[test]
fn wt_can_follow_another_stream_part_and_precede_datagrams() {
    let (client, layer) = memory_layers();
    let server = End::<More>::new(
        layer,
        Role::Server,
        hatate_connection::protocol::PartLocals(list![
            (),
            (),
            hatate_connection_extended_connect::Settings::enabled(),
            hatate_connection_web_transport::Config::enabled(),
            hatate_connection_datagram::Config::enabled()
        ]),
    );
    let control = client.open_unidirectional();
    control.write(&CLIENT_CONTROL);
    let connect = client.open_bidirectional();
    connect.send.write(&wire_connect());
    let mut request = complete(&[&server], server.handle.accept_request()).unwrap();
    assert!(matches!(
        complete(
            &[&server],
            request
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
    complete(&[&server], server.handle.peer_settings(|_| ())).unwrap();
    let session = Session::declare(request).unwrap();
    let session = crate::common::running(
        complete(&[&server], session.write_response(common::response(200))).unwrap(),
    );
    let streams = session.session.clone();
    let bi = client.open_bidirectional();
    let uni = client.open_unidirectional();
    uni.write(&[0x80, 0, 0, 0x54, 0x40, 0, 0x31]);
    bi.send.write(&[0x40, 0x41, 0x40, 0, 0x32]);
    let mut read = complete(&[&server], streams.accept_unidirectional()).unwrap();
    let mut pair = complete(&[&server], streams.accept_bidirectional()).unwrap();
    expect_payload(
        &mut read,
        uni.stream_id(),
        StreamStart::Unidirectional,
        0x31,
    );
    expect_payload(
        &mut pair.receive,
        bi.send.stream_id(),
        StreamStart::Bidirectional,
        0x32,
    );
    assert_eq!(pair.send.id(), bi.send.stream_id());
    assert_eq!(client.closed(), None);
    assert_eq!(uni.stopped(), None);
    assert_eq!(bi.send.stopped(), None);
    assert_eq!(bi.receive.reset_code(), None);
}

#[test]
fn a_part_beyond_the_first_segment_keeps_its_position_in_the_full_wire_list() {
    use hatate_connection::protocol::{
        PartListStart,
        streams::{Layout, Receive, Routes, Select, StreamExtension},
    };
    use hatate_connection_web_transport::Part as W;
    use hatate_wire::stream::class::ClientInitiatedUnidirectional as Class;
    use hatate_wire::stream::part::StreamPart;
    use nitori_call::DirectAccess;
    use nitori_driver::nitori_hetero::{
        List,
        position::{In, Next},
        sum::Alternative,
    };
    use nitori_io::Value;
    use sakuya_var_int::VarIntField;
    use silent::Marker as M;
    // Each silent entry occupies a position but claims no value. The
    // settings-only part has the same position in both lists.
    type Parts = List![
        Http,
        M,
        M,
        M,
        hatate_connection_extended_connect::Part,
        M,
        M,
        M,
        M,
        W
    ];
    type E = <Parts as nitori_driver::nitori_hetero::list::NonEmpty>::Tail;
    fn checked<T: Routes<MemoryLayer>>() {}
    checked::<E>();
    type Table = <E as Layout<MemoryLayer>>::Table;
    fn same_table<T: PartListStart<Wires = Table>>() {}
    same_table::<Parts>();
    type All = <E as Layout<MemoryLayer>>::Item;
    type WtItem = <W as StreamExtension<MemoryLayer>>::Item;
    let (client, server) = memory_layers();
    let _sender = client.open_unidirectional();
    let field = Value {
        value: VarIntField::shortest(StreamStart::Unidirectional.value()),
        metadata: (),
    };
    let Poll::Ready(Ok(stream)) = poll(pin!(<hatate_wire_web_transport::Part as StreamPart<
        Class,
        Table,
    >>::read((), field, DirectAccess(&[0u8][..]),))) else {
        panic!("a complete WebTransport stream header should decode");
    };
    let stream = <hatate_wire_web_transport::Part as StreamPart<Class, Table>>::map_stream_io(
        stream,
        |_| server.accept_unidirectional().unwrap(),
    );
    let value = <W as Receive<MemoryLayer, Class, Table>>::receive(stream, ());
    let item = <All as Alternative<WtItem, Next<In<6>>>>::inject(value);
    let rest = match <E as Select<MemoryLayer, M>>::select(item) {
        Ok(never) => match never {},
        Err(item) => item,
    };
    assert!(<E as Select<MemoryLayer, W>>::select(rest).is_ok());
}
