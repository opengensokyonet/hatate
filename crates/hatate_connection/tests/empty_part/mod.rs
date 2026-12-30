//! A driver-only test part claims no settings, frames, error codes, or streams.
use hatate_wire::{
    error_code::ErrorCodePart,
    frame::set::{FramePart, FramePartOn},
    registry::ClaimedValues,
    settings::set::SettingsPart,
    stream::{
        class::StreamClass,
        kind::StreamKind,
        part::{StreamPart, StreamVerdict},
    },
    stream_type::StreamTypePart,
};
use nitori_call::ReceiverAccess;
use nitori_driver::nitori_hetero::{list::List0, sum::Sum0};
use nitori_io::{Combine, Read, Value};
use sakuya_var_int::{VarInt, VarIntField};

pub struct Wire;

impl SettingsPart for Wire {
    type Settings = List0;
}

impl FramePart for Wire {
    const FRAME_TYPES: &'static ClaimedValues = &ClaimedValues::NONE;
}

impl<K: StreamKind> FramePartOn<K> for Wire {
    type FrameType = Sum0;
}

impl ErrorCodePart for Wire {
    const ERROR_CODES: &'static ClaimedValues = &ClaimedValues::NONE;
}

impl StreamTypePart for Wire {
    const STREAM_TYPES: &'static ClaimedValues = &ClaimedValues::NONE;
}

impl<C: StreamClass, L> StreamPart<C, L> for Wire {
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

macro_rules! no_streams {
    ($part:ty) => {
        use hatate_connection::{
            protocol::streams::{Class, Receive, StreamExtension},
            quic::QuicLayer,
        };
        use nitori_driver::nitori_hetero::sum::Sum0;

        impl<Y: QuicLayer> StreamExtension<Y> for $part {
            type Item = Sum0;
            const BIDIRECTIONAL: bool = false;
        }

        impl<Y: QuicLayer, C: Class, L> Receive<Y, C, L> for $part {
            fn receive(stream: Sum0, _: C::Other<Y>) -> Sum0 {
                match stream {}
            }
        }
    };
}
pub(crate) use no_streams;
