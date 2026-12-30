//! Extended CONNECT on HTTP/3 ([RFC 9220]): the wire part.
//!
//! The extension adds one setting, SETTINGS_ENABLE_CONNECT_PROTOCOL
//! (0x08), with which a server lets the client send Extended CONNECT
//! requests ([RFC 8441 §3]). Put [`Part`] in a connection's list of parts to
//! read it; without it, the setting is unknown and ignored.
//!
//! [RFC 9220]: https://www.rfc-editor.org/rfc/rfc9220.html
//! [RFC 8441 §3]: https://www.rfc-editor.org/rfc/rfc8441.html#section-3
#![no_std]
#![forbid(unsafe_code)]
#![warn(
    missing_docs,
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::alloc_instead_of_core
)]

use hatate_wire::{
    error_code::ErrorCodePart,
    frame::set::{FramePart, FramePartOn},
    registry::ClaimedValues,
    settings::{KeyedSetting, set::SettingsPart},
    stream::{
        class::StreamClass,
        kind::StreamKind,
        part::{StreamPart, StreamVerdict},
    },
    stream_type::StreamTypePart,
};
use nitori_call::ReceiverAccess;
use nitori_hetero::{List, sum::Sum0};
use nitori_io::{Combine, Read, Value};
use sakuya_var_int::{VarInt, VarIntField};
use snafu::Snafu;

/// The part of Extended CONNECT: one setting, no frame types or stream
/// types.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Part;

/// SETTINGS_ENABLE_CONNECT_PROTOCOL (0x08) is 0 or 1. Receiving 1 lets
/// a client use Extended CONNECT. A setting received by a server has no effect
/// ([RFC 8441 §3]).
///
/// [RFC 8441 §3]: https://www.rfc-editor.org/rfc/rfc8441.html#section-3
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EnableConnectProtocol {
    value: VarIntField<VarInt>,
}

impl EnableConnectProtocol {
    /// The setting with value 1 if `enabled`, else 0, in its shortest
    /// encoding.
    pub fn new(enabled: bool) -> Self {
        Self {
            value: VarIntField::shortest(VarInt::from_u32(u32::from(enabled))),
        }
    }

    /// Whether the value is 1.
    pub fn enabled(&self) -> bool {
        self.value.get().get() == 1
    }

    /// The value as it is on the wire.
    pub const fn value(&self) -> VarIntField<VarInt> {
        self.value
    }
}

impl KeyedSetting for EnableConnectProtocol {
    type ValueError = EnableConnectProtocolValueError;
    const IDENTIFIER: VarInt = VarInt::from_u32(0x08);

    fn from_value(value: VarIntField<VarInt>) -> Result<Self, EnableConnectProtocolValueError> {
        if value.get().get() > 1 {
            return Err(EnableConnectProtocolValueError { value: value.get() });
        }
        Ok(Self { value })
    }

    fn value(&self) -> VarIntField<VarInt> {
        self.value
    }
}

/// A SETTINGS_ENABLE_CONNECT_PROTOCOL value other than 0 or 1.
///
/// [RFC 8441 §3] requires the value to be 0 or 1 and says nothing of a
/// receiver that gets another; this crate rejects it as a connection error
/// of type H3_SETTINGS_ERROR, which RFC 9114 defines for a SETTINGS frame
/// whose contents are invalid ([RFC 9114 §8.1]).
///
/// [RFC 8441 §3]: https://www.rfc-editor.org/rfc/rfc8441.html#section-3
/// [RFC 9114 §8.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-8.1
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(display("SETTINGS_ENABLE_CONNECT_PROTOCOL is {} rather than 0 or 1", value.get()))]
pub struct EnableConnectProtocolValueError {
    value: VarInt,
}

impl EnableConnectProtocolValueError {
    /// The value received.
    pub const fn value(&self) -> VarInt {
        self.value
    }
}

impl SettingsPart for Part {
    type Settings = List![EnableConnectProtocol];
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
