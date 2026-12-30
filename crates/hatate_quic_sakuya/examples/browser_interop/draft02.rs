//! Advertise draft-02/07 browser settings alongside draft-17. Stream types and
//! HTTP datagram framing are shared with the main WebTransport part.
use hatate_connection::{
    ConnectionChoices, ConnectionComposition,
    protocol::{
        PartKeeps, PartStart, TrackRequestStreams,
        stream_ends::PartStreamEnds,
        streams::{Class, Receive, StreamExtension},
    },
    quic::QuicLayer,
};
use hatate_wire::{
    Role,
    error_code::ErrorCodePart,
    frame::set::{FramePart, FramePartOn},
    registry::ClaimedValues,
    settings::{
        Keyed, KeyedSetting,
        set::{SettingList, SettingsPart},
    },
    stream::{
        class::StreamClass,
        kind::StreamKind,
        part::{StreamPart, StreamVerdict},
    },
    stream_type::StreamTypePart,
};
use nitori_call::ReceiverAccess;
use nitori_driver::id::Numbered;
use nitori_hetero::{List, list::list, sum::Sum0};
use nitori_io::{Combine, Read, Value};
use sakuya_var_int::{VarInt, VarIntField};

#[derive(Numbered)]
pub struct Part;
macro_rules! browser_settings {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [ext {} []] }
    };
}
pub(crate) use browser_settings as Part;

impl<C: ConnectionChoices, P> hatate_connection::protocol::Part<C, P> for Part {
    type Output = P;
}
impl<T: ConnectionComposition> TrackRequestStreams<T> for Part {}
impl<T: ConnectionComposition> PartKeeps<T> for Part {}
impl<T: ConnectionComposition> PartStreamEnds<T> for Part {}
impl<Y: QuicLayer> StreamExtension<Y> for Part {
    type Item = Sum0;
    const BIDIRECTIONAL: bool = false;
}

impl<Y: QuicLayer, C: Class, L> Receive<Y, C, L> for Part {
    fn receive(stream: Sum0, _: C::Other<Y>) -> Sum0 {
        match stream {}
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrowserSetting<const ID: u32>(VarIntField<VarInt>);
pub type EnableWebTransport = BrowserSetting<0x2b60_3742>;
pub type MaxSessions = BrowserSetting<0xc671_706a>;

impl<const ID: u32> BrowserSetting<ID> {
    pub fn one() -> Self {
        Self(VarIntField::shortest(1u8.into()))
    }
}
impl<const ID: u32> KeyedSetting for BrowserSetting<ID> {
    type ValueError = !;
    const IDENTIFIER: VarInt = VarInt::from_u32(ID);
    fn from_value(value: VarIntField<VarInt>) -> Result<Self, !> {
        Ok(Self(value))
    }
    fn value(&self) -> VarIntField<VarInt> {
        self.0
    }
}
impl PartStart for Part {
    type Wire = Self;
    type Local = ();
    fn local_slots((): (), role: Role) -> <<Self as SettingsPart>::Settings as SettingList>::Slots {
        list![
            (role == Role::Server).then(|| Keyed::new(EnableWebTransport::one())),
            (role == Role::Server).then(|| Keyed::new(MaxSessions::one()))
        ]
    }
}
impl SettingsPart for Part {
    type Settings = List![EnableWebTransport, MaxSessions];
}

impl FramePart for Part {
    const FRAME_TYPES: &'static ClaimedValues = &ClaimedValues::NONE;
}

/// No frame types, on any kind of stream.
impl<K: StreamKind> FramePartOn<K> for Part {
    type FrameType = Sum0;
}

impl ErrorCodePart for Part {
    const ERROR_CODES: &'static ClaimedValues = &ClaimedValues::NONE;
}

impl StreamTypePart for Part {
    const STREAM_TYPES: &'static ClaimedValues = &ClaimedValues::NONE;
}

/// No streams of its own, in any class.
impl<C: StreamClass, L> StreamPart<C, L> for Part {
    type Claimed = Sum0;
    type Rejection = !;
    type Stream<I, M> = Sum0;
    type ReadError<E> = !;

    fn map_stream_io<I, U, M>(stream: Sum0, _map: impl FnOnce(I) -> U) -> Sum0 {
        match stream {}
    }

    fn judge(_value: VarInt, _skipped: bool) -> StreamVerdict<Sum0, !> {
        StreamVerdict::NotClaimed
    }

    type Reading<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone> =
        core::future::Ready<Result<Sum0, !>>;

    fn read<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>(
        claimed: Sum0,
        _field: Value<VarIntField<VarInt>, M>,
        _io: I,
    ) -> Self::Reading<I, M> {
        match claimed {}
    }
}
