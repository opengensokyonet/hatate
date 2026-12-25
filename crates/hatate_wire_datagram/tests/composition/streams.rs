use super::{
    All, ControlStreamKind, ErrorCode, ErrorCodeOf, Http3Only, List, PacedSlice, Read,
    ReceiverAccess, Skip, VarInt, call,
};
use hatate_wire::{
    frame::set::FramePartOn,
    stream::{
        ReceivedStream,
        class::{
            ClientInitiatedBidirectional, ClientInitiatedUnidirectional,
            ServerInitiatedBidirectional, ServerInitiatedUnidirectional,
        },
        codec::{
            ReadBidirectionalStreamError, ReadUnidirectionalStreamError,
            ReceivedBidirectionalStream, ReceivedUnidirectionalStream,
        },
        http3::Http3UnidirectionalStream,
        kind::{PushStreamKind, RequestStreamKind},
        part::{StreamSet, StreamVerdict},
    },
};
use nitori_codec::DecodeFrom as _;
use nitori_hetero::sum::{Sum0, Sum1, Sum3};

/// How a stream of the parts of a list started.
#[derive(Debug, PartialEq, Eq)]
enum Started {
    /// A request stream at its first frame, of this type.
    Request(u64),
    /// A control stream at its first frame, of this type.
    Control(u64),
    /// A push stream with this Push ID, at its first frame, of this type.
    Push(u64, u64),
    QpackEncoder,
    QpackDecoder,
    /// A stream no part claims, with its value.
    Unknown(u64),
    /// No first value: the stream ended or held only reserved frames.
    Empty,
    /// A part rejects the stream with this code.
    Rejected(ErrorCode),
}

/// What a unidirectional stream that was read comes to, given the part of
/// HTTP/3's stream out of the known stream's sum.
macro_rules! started_unidirectional {
    ($stream:expr, |$known:ident| $http3:expr) => {
        match $stream.map(|stream| stream.into_stream()) {
            Err(ReadUnidirectionalStreamError::EndedBeforeType) => Started::Empty,
            Err(error) => panic!("{error:?}"),
            Ok(ReceivedStream::Unknown(unknown)) => Started::Unknown(unknown.value().get()),
            Ok(ReceivedStream::Known(known)) => {
                let $known = known.into_stream();
                match $http3 {
                    Http3UnidirectionalStream::Control(control) => {
                        let mut control = control.read_first_frame().await.unwrap();
                        Started::Control(control.frame().frame_type().value().get())
                    }
                    Http3UnidirectionalStream::Push(push) => {
                        let push = push.read_push_id().await.unwrap();
                        let push_id = push.push_id().get().get().get();
                        let mut frames = push.read_first_frame().await.unwrap().unwrap();
                        Started::Push(push_id, frames.frame().frame_type().value().get())
                    }
                    Http3UnidirectionalStream::QpackEncoder(_) => Started::QpackEncoder,
                    Http3UnidirectionalStream::QpackDecoder(_) => Started::QpackDecoder,
                }
            }
        }
    };
}

/// Reads the start of streams with the parts of a list. `$known` takes the
/// sum of the streams the parts of the list give and returns the stream of
/// HTTP/3, the only part that has any; the others' are empty.
macro_rules! streams {
    ($request:ident, $unidirectional:ident, $list:ty, |$known:ident| $http3:expr) => {
        /// A client-initiated bidirectional stream.
        #[call(sync)]
        async fn $request<
            F: Read + Skip<Count = usize, Metadata = ()>,
            A: ReceiverAccess<Family = F>,
        >(
            io: &mut A,
        ) -> Started
        where
            <F as Read>::Error: core::fmt::Debug
                + hatate_wire::error_code::ErrorCodeOf<hatate_wire::error_code::ErrorCode>,
        {
            match ReceivedBidirectionalStream::<$list, ClientInitiatedBidirectional, _, ()>::decode_from(
                &mut *io,
            )
            .await
            {
                Err(ReadBidirectionalStreamError::EndedBeforeType) => Started::Empty,
                Err(error) => Started::Rejected(error.error_code().unwrap()),
                Ok(ReceivedStream::Unknown(unknown)) => {
                    Started::Unknown(unknown.value().get())
                }
                Ok(ReceivedStream::Known(known)) => {
                    let $known = known.into_stream();
                    let mut request = $http3;
                    Started::Request(request.frame().frame_type().value().get())
                }
            }
        }

        /// A unidirectional stream that the peer opened; `server` tells whether
        /// the server opened it.
        #[call(sync)]
        async fn $unidirectional<
            F: Read + Skip<Count = usize, Metadata = ()>,
            A: ReceiverAccess<Family = F>,
        >(
            io: &mut A,
            server: bool,
        ) -> Started
        where
            <F as Read>::Error: core::fmt::Debug
                + hatate_wire::error_code::ErrorCodeOf<hatate_wire::error_code::ErrorCode>,
        {
            if server {
                let stream = ReceivedUnidirectionalStream::<
                    $list,
                    ServerInitiatedUnidirectional,
                    _,
                    (),
                >::decode_from(&mut *io)
                .await;
                started_unidirectional!(stream, |$known| $http3)
            } else {
                let stream = ReceivedUnidirectionalStream::<
                    $list,
                    ClientInitiatedUnidirectional,
                    _,
                    (),
                >::decode_from(&mut *io)
                .await;
                started_unidirectional!(stream, |$known| $http3)
            }
        }
    };
}

streams!(request_all, unidirectional_all, All, |known| match known {
    Sum3::V0(http3) => http3,
    Sum3::V1(none) => match none {},
    Sum3::V2(none) => match none {},
    Sum3::Next(none) => match none {},
});
streams!(
    request_reversed,
    unidirectional_reversed,
    Reversed,
    |known| match known {
        Sum3::V0(none) => match none {},
        Sum3::V1(none) => match none {},
        Sum3::V2(http3) => http3,
        Sum3::Next(none) => match none {},
    }
);
streams!(
    request_http3_only,
    unidirectional_http3_only,
    Http3Only,
    |known| match known {
        Sum1::V0(http3) => http3,
        Sum1::Next(none) => match none {},
    }
);

type Reversed = List![
    hatate_wire_extended_connect::Part,
    hatate_wire_datagram::Part,
    hatate_wire::Part
];

#[test]
fn the_extensions_add_no_frame_types_or_streams_of_their_own() {
    // No frames on any kind of stream.
    fn none<K: hatate_wire::stream::kind::StreamKind, P: FramePartOn<K>>() -> bool
    where
        P::FrameType: 'static,
    {
        core::any::TypeId::of::<P::FrameType>() == core::any::TypeId::of::<Sum0>()
    }
    assert!(none::<RequestStreamKind, hatate_wire_datagram::Part>());
    assert!(none::<ControlStreamKind, hatate_wire_datagram::Part>());
    assert!(none::<PushStreamKind, hatate_wire_datagram::Part>());
    assert!(none::<RequestStreamKind, hatate_wire_extended_connect::Part>());
    assert!(none::<ControlStreamKind, hatate_wire_extended_connect::Part>());
    assert!(none::<PushStreamKind, hatate_wire_extended_connect::Part>());
    assert!(!none::<RequestStreamKind, hatate_wire::Part>());

    // No streams in any class: every value is not theirs.
    for value in 0..0x100u32 {
        let value = VarInt::from_u32(value);
        for skipped in [false, true] {
            assert_eq!(
                <List![
                    hatate_wire_datagram::Part,
                    hatate_wire_extended_connect::Part
                ] as StreamSet<ClientInitiatedUnidirectional, All>>::judge(
                    value, skipped
                ),
                StreamVerdict::NotClaimed
            );
        }
    }
}

/// What a list's verdict on a value is, apart from the form of the claim.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Claimed,
    NotClaimed,
    Error(ErrorCode),
    ErrorUnlessClaimed(ErrorCode),
}

fn verdict<T, R: ErrorCodeOf<ErrorCode>>(verdict: StreamVerdict<T, R>) -> Verdict {
    let code = |reason: R| reason.error_code().expect("a rejection has a code");
    match verdict {
        StreamVerdict::Claimed(_) => Verdict::Claimed,
        StreamVerdict::NotClaimed => Verdict::NotClaimed,
        StreamVerdict::Error(reason) => Verdict::Error(code(reason)),
        StreamVerdict::ErrorUnlessClaimed(reason) => Verdict::ErrorUnlessClaimed(code(reason)),
    }
}

#[test]
fn the_extensions_change_no_verdict_of_the_list_in_any_class() {
    macro_rules! same {
        ($class:ty, $value:expr, $skipped:expr) => {
            assert_eq!(
                verdict(<All as StreamSet<$class, All>>::judge($value, $skipped)),
                verdict(<Http3Only as StreamSet<$class, Http3Only>>::judge(
                    $value, $skipped
                )),
                "{} {:?}",
                stringify!($class),
                $value
            );
            assert_eq!(
                verdict(<Reversed as StreamSet<$class, Reversed>>::judge(
                    $value, $skipped
                )),
                verdict(<Http3Only as StreamSet<$class, Http3Only>>::judge(
                    $value, $skipped
                )),
                "{} {:?}",
                stringify!($class),
                $value
            );
        };
    }
    let mut values: Vec<u64> = (0..0x100).chain([0x3fff, 0x4000, (1 << 62) - 1]).collect();
    for n in [0, 1, 2, 100, 1 << 30] {
        values.push(hatate_wire::registry::reserved(n).unwrap().get());
    }
    for value in values {
        let value = VarInt::new(value).unwrap();
        for skipped in [false, true] {
            same!(ClientInitiatedBidirectional, value, skipped);
            same!(ServerInitiatedBidirectional, value, skipped);
            same!(ClientInitiatedUnidirectional, value, skipped);
            same!(ServerInitiatedUnidirectional, value, skipped);
        }
    }
}

#[test]
fn a_list_with_the_extensions_reads_request_streams_wherever_the_part_of_http3_is() {
    let wire = [0x01, 0x02, 0xaa, 0xbb];
    for list in 0..3 {
        // A reserved frame before it changes nothing.
        let wire = [&[0x21, 0x00][..], &wire].concat();
        let mut input = PacedSlice::new(&wire);
        let started = match list {
            0 => input.sync_request_all_unpin(),
            1 => input.sync_request_reversed_unpin(),
            _ => input.sync_request_http3_only_unpin(),
        };
        assert_eq!(started, Started::Request(0x01), "list {list}");
    }
    // Values no part claims are skipped as unknown frames on client-initiated
    // bidirectional streams: followed by HEADERS they yield the request, and
    // followed by EOF they yield Empty.
    for value in [0x33u8, 0x0a, 0x0b] {
        let with_headers = [value, 0x01, 0xaa, 0x01, 0x00];
        let mut input = PacedSlice::new(&with_headers);
        assert_eq!(input.sync_request_all_unpin(), Started::Request(0x01));
        let mut input = PacedSlice::new(&with_headers);
        assert_eq!(input.sync_request_reversed_unpin(), Started::Request(0x01));

        let only_unknown = [value, 0x00];
        let mut input = PacedSlice::new(&only_unknown);
        assert_eq!(input.sync_request_all_unpin(), Started::Empty);
        let mut input = PacedSlice::new(&only_unknown);
        assert_eq!(input.sync_request_reversed_unpin(), Started::Empty);
    }
    let mut input = PacedSlice::new(&[]);
    assert_eq!(input.sync_request_all_unpin(), Started::Empty);
    // PUSH_PROMISE, HTTP/2's types and the frames of other streams are
    // rejected as without the extensions.
    for value in [0x02u8, 0x03, 0x04, 0x05, 0x07, 0x0d] {
        let wire = [value, 0x00];
        for started in [
            PacedSlice::new(&wire).sync_request_all_unpin(),
            PacedSlice::new(&wire).sync_request_reversed_unpin(),
            PacedSlice::new(&wire).sync_request_http3_only_unpin(),
        ] {
            assert_eq!(started, Started::Rejected(ErrorCode::H3_FRAME_UNEXPECTED));
        }
    }
}

#[test]
fn a_list_with_the_extensions_reads_control_push_and_qpack_streams() {
    macro_rules! check {
        ($module:ident) => {
            // The control stream, at its SETTINGS frame, from both sides.
            for server in [false, true] {
                let mut input = PacedSlice::new(&[0x00, 0x04, 0x02, 0x33, 0x01]);
                assert_eq!(input.$module(server), Started::Control(0x04));
            }
            // A server's push stream.
            let mut input = PacedSlice::new(&[0x01, 0x07, 0x01, 0x00]);
            assert_eq!(input.$module(true), Started::Push(7, 0x01));
            let mut input = PacedSlice::new(&[0x02]);
            assert_eq!(input.$module(true), Started::QpackEncoder);
            let mut input = PacedSlice::new(&[0x03]);
            assert_eq!(input.$module(false), Started::QpackDecoder);
            // What no part claims is unknown, the types of the extensions
            // included: they have none.
            for value in [0x04u8, 0x08, 0x33] {
                let wire = [value];
                let mut input = PacedSlice::new(&wire);
                assert_eq!(input.$module(true), Started::Unknown(u64::from(value)));
            }
            let mut input = PacedSlice::new(&[]);
            assert_eq!(input.$module(true), Started::Empty);
        };
    }
    check!(sync_unidirectional_all_unpin);
    check!(sync_unidirectional_reversed_unpin);
    check!(sync_unidirectional_http3_only_unpin);
}
