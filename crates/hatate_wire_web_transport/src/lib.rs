//! WebTransport over HTTP/3
//! ([draft-ietf-webtrans-http3-17][draft]): the wire part.
//!
//! The extension adds the setting SETTINGS_WT_ENABLED, with which an endpoint
//! states that it supports WebTransport over HTTP/3, the settings
//! [`WtInitialMaxStreamsUni`], [`WtInitialMaxStreamsBidi`] and
//! [`WtInitialMaxData`], which give the initial limits of session flow control
//! ([draft §5.5]), and the error codes
//! [`WT_ALPN_ERROR`], [`WT_REQUIREMENTS_NOT_MET`],
//! [`WT_BUFFERED_STREAM_REJECTED`], [`WT_SESSION_GONE`] and
//! [`WT_FLOW_CONTROL_ERROR`].
//! Select [`Part`] to read the settings and both WebTransport stream starts.
//! Without it, the settings are unknown and ignored. [`StreamHeader`] retains
//! the encoding and metadata of both fields. Application data follows
//! the session ID. [`StreamErrorCode`] maps application errors to HTTP/3.
//!
//! A unidirectional WebTransport stream starts with its type (0x54). The
//! initiating direction of a bidirectional stream starts with a signal (0x41)
//! that occupies a frame type number and has no Length field. Both starts are
//! followed immediately by the complete CONNECT stream ID, then application
//! data. The reply direction has no header.
//!
//! # Draft versions
//!
//! The codepoint of SETTINGS_WT_ENABLED that [`WtEnabled`] has is the one of
//! draft-17 ([draft §9.2]). While WebTransport is a draft, versions that
//! change it incompatibly each have a codepoint of their own, an endpoint
//! that supports several sends the setting once for each, and the highest
//! version both support is the one in use ([draft §7.1]). One codepoint is
//! one type of this crate, and the part reads each of them as its own
//! setting.
//!
//! [draft]: https://datatracker.ietf.org/doc/draft-ietf-webtrans-http3/17/
//! [draft §5.5]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.5
//! [draft §7.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-7.1
//! [draft §9.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-9.2
#![no_std]
#![feature(impl_trait_in_assoc_type)]
#![forbid(unsafe_code)]
#![warn(
    missing_docs,
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::alloc_instead_of_core
)]

use core::ops::RangeInclusive;
use hatate_wire::{
    Role,
    error_code::{ErrorCode, ErrorCodePart},
    frame::{
        codec::UnexpectedFrameTypeError,
        set::{FramePart, FramePartOn},
    },
    registry::ClaimedValues,
    settings::{KeyedSetting, set::SettingsPart},
    stream::{
        TypedStream,
        class::{
            ClientInitiatedBidirectional, ClientInitiatedUnidirectional,
            ServerInitiatedBidirectional, ServerInitiatedUnidirectional,
        },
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

mod flow_control;
pub use flow_control::{
    WtInitialMaxData, WtInitialMaxStreamsBidi, WtInitialMaxStreamsError, WtInitialMaxStreamsUni,
};
mod stream_header;
use stream_header::finish_header;
pub use stream_header::{
    ReadStreamHeaderError, SessionId, SessionIdError, StreamHeader, StreamStart,
    WriteStreamHeaderError,
};

/// WT_ALPN_ERROR (0x0817b3dd): a WebTransport session was aborted because
/// the negotiation of the application protocol failed, which the endpoint
/// that finds it states by resetting the CONNECT stream with it
/// ([draft §3.3]).
///
/// [draft §3.3]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.3
pub const WT_ALPN_ERROR: ErrorCode = ErrorCode::new(VarInt::from_u32(0x0817_b3dd));

/// WT_REQUIREMENTS_NOT_MET (0x212c0d48): an HTTP/3 connection was closed
/// because the peer lacks what WebTransport requires of it, a setting or a
/// transport parameter. A client that does not wish to use the connection
/// for anything else may close it with this code when the server's SETTINGS
/// and transport parameters do not meet the requirements, to aid in
/// debugging ([draft §3.1]).
///
/// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
pub const WT_REQUIREMENTS_NOT_MET: ErrorCode = ErrorCode::new(VarInt::from_u32(0x212c_0d48));

/// WT_BUFFERED_STREAM_REJECTED (0x3994bd84). A WebTransport data stream
/// was rejected because the number of streams waiting for an established
/// session exceeded the endpoint's limit. Its session is unaffected
/// ([draft §4.6], [draft §9.5]).
///
/// [draft §4.6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4.6
/// [draft §9.5]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-9.5
pub const WT_BUFFERED_STREAM_REJECTED: ErrorCode = ErrorCode::new(VarInt::from_u32(0x3994_bd84));

/// WT_SESSION_GONE (0x170d7b68): a WebTransport data stream was aborted
/// because its session has closed. An endpoint that no longer reads the
/// CONNECT stream of a session also stops it with this code
/// ([draft §6]).
///
/// [draft §6]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-6
pub const WT_SESSION_GONE: ErrorCode = ErrorCode::new(VarInt::from_u32(0x170d_7b68));

/// WT_FLOW_CONTROL_ERROR (0x045d4487): a WebTransport session was aborted
/// because of a flow control error ([draft §9.5]).
///
/// [draft §9.5]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-9.5
pub const WT_FLOW_CONTROL_ERROR: ErrorCode = ErrorCode::new(VarInt::from_u32(0x045d_4487));

/// The WebTransport settings, unidirectional stream type and bidirectional
/// stream signal. The signal occupies a frame type number without a Length.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Part;

/// SETTINGS_WT_ENABLED of draft-17 (0x20b8933b): 0 or 1. 1 states that the
/// sender supports WebTransport over HTTP/3 ([draft §3.1], [draft §9.2]).
///
/// This codepoint is that of the version of the draft this crate follows;
/// another version of the draft has another codepoint, and so another type
/// ([draft §7.1]).
///
/// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
/// [draft §7.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-7.1
/// [draft §9.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-9.2
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WtEnabled {
    value: VarIntField<VarInt>,
}

impl WtEnabled {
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

impl KeyedSetting for WtEnabled {
    type ValueError = WtEnabledValueError;
    const IDENTIFIER: VarInt = VarInt::from_u32(0x20b8_933b);

    fn from_value(value: VarIntField<VarInt>) -> Result<Self, WtEnabledValueError> {
        if value.get().get() > 1 {
            return Err(WtEnabledValueError { value: value.get() });
        }
        Ok(Self { value })
    }

    fn value(&self) -> VarIntField<VarInt> {
        self.value
    }

    /// The setting has no meaning when a client sends it, and a server
    /// ignores it ([draft §3.1]).
    ///
    /// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
    fn is_ignored_from(sender: Role) -> bool {
        sender == Role::Client
    }
}

/// A SETTINGS_WT_ENABLED value other than 0 or 1.
///
/// A client that receives a value above 1 treats it as a connection error of
/// type H3_SETTINGS_ERROR ([draft §3.1]). A server ignores the setting, so it
/// does not check the value ([`KeyedSetting::is_ignored_from`]).
///
/// [draft §3.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-3.1
#[derive(Debug, Clone, Copy, PartialEq, Eq, Snafu)]
#[snafu(display("SETTINGS_WT_ENABLED is {} rather than 0 or 1", value.get()))]
pub struct WtEnabledValueError {
    value: VarInt,
}

impl WtEnabledValueError {
    /// The value received.
    pub const fn value(&self) -> VarInt {
        self.value
    }
}

impl SettingsPart for Part {
    type Settings = List![
        WtEnabled,
        WtInitialMaxStreamsUni,
        WtInitialMaxStreamsBidi,
        WtInitialMaxData
    ];
}

const SIGNAL: VarInt = VarInt::from_u32(0x41);
const STREAM: VarInt = VarInt::from_u32(0x54);

impl FramePart for Part {
    const FRAME_TYPES: &'static ClaimedValues = &ClaimedValues::NONE;
    const STREAM_SIGNALS: &'static ClaimedValues = &ClaimedValues::new(&[SIGNAL..=SIGNAL]);
}

/// A WebTransport signal can only open a stream.
impl<K: StreamKind> FramePartOn<K> for Part {
    type FrameType = Sum0;
}

/// The codes of the protocol, and the range that carries the codes of
/// applications ([`StreamErrorCode`]).
impl ErrorCodePart for Part {
    const ERROR_CODES: &'static ClaimedValues = &ClaimedValues::new(&[
        WT_ALPN_ERROR.value()..=WT_ALPN_ERROR.value(),
        WT_REQUIREMENTS_NOT_MET.value()..=WT_REQUIREMENTS_NOT_MET.value(),
        WT_BUFFERED_STREAM_REJECTED.value()..=WT_BUFFERED_STREAM_REJECTED.value(),
        WT_SESSION_GONE.value()..=WT_SESSION_GONE.value(),
        WT_FLOW_CONTROL_ERROR.value()..=WT_FLOW_CONTROL_ERROR.value(),
        StreamErrorCode::HTTP_CODES,
    ]);
}

impl StreamTypePart for Part {
    const STREAM_TYPES: &'static ClaimedValues = &ClaimedValues::new(&[STREAM..=STREAM]);
}

/// A decoded WebTransport stream header and the original source at
/// the first application byte. Both stream classes yield the same parts.
#[derive(Debug)]
pub struct StreamParts<I, M> {
    /// The stream type or signal and the session ID.
    pub header: StreamHeader<M>,
    /// The underlying byte stream, positioned after both fields.
    pub io: I,
}

// Only the stream classifier constructs the typed streams. Their header
// cannot be replaced with one from the other registry.
macro_rules! received_stream {
    ($name:ident, $description:literal) => {
        #[doc = $description]
        #[derive(Debug)]
        pub struct $name<I, M>(StreamParts<I, M>);

        impl<I, M> $name<I, M> {
            /// The original stream header, including field widths and metadata.
            pub const fn header(&self) -> &StreamHeader<M> {
                &self.0.header
            }

            /// Recover the stream header and the source without copying either.
            pub fn into_parts(self) -> StreamParts<I, M> {
                self.0
            }
        }
    };
}

received_stream!(
    UniStream,
    "A unidirectional stream after the classifier read its header."
);
received_stream!(
    BiStream,
    "The initiating direction of a bidirectional stream after its header."
);

impl<I, M> TypedStream for UniStream<I, M> {
    fn stream_type(&self) -> VarInt {
        STREAM
    }
}

fn unidirectional(value: VarInt, _: bool) -> StreamVerdict<(), !> {
    if value == STREAM {
        StreamVerdict::Claimed(())
    } else {
        StreamVerdict::NotClaimed
    }
}

fn bidirectional(value: VarInt, skipped: bool) -> StreamVerdict<(), UnexpectedFrameTypeError> {
    if value != SIGNAL {
        return StreamVerdict::NotClaimed;
    }
    if skipped {
        StreamVerdict::Error(UnexpectedFrameTypeError::NotAllowedOnStream { frame_type: value })
    } else {
        StreamVerdict::Claimed(())
    }
}

// Both initiators use the same start in each direction. The classifier
// has already consumed the type or signal when it hands the stream over.
macro_rules! stream_part {
    ($stream:ident, $start:ident, $judge:ident, $rejection:ty, $($class:ty),+) => {
        $(impl<L> StreamPart<$class, L> for Part {
            type Claimed = ();
            type Rejection = $rejection;
            type Stream<I, M> = $stream<I, M>;
            type ReadError<E> = ReadStreamHeaderError<E>;

            fn map_stream_io<I, U, M>(
                stream: $stream<I, M>,
                map: impl FnOnce(I) -> U,
            ) -> $stream<U, M> {
                let StreamParts { header, io } = stream.into_parts();
                $stream(StreamParts { header, io: map(io) })
            }

            fn judge(value: VarInt, skipped: bool) -> StreamVerdict<(), $rejection> {
                $judge(value, skipped)
            }

            type Reading<
                I: ReceiverAccess<Family: Read<Metadata = M>>,
                M: Combine + Unpin + Clone,
            > = impl Future<Output = Result<
                $stream<I, M>, ReadStreamHeaderError<<I::Family as Read>::Error>
            >>;

            fn read<I: ReceiverAccess<Family: Read<Metadata = M>>, M: Combine + Unpin + Clone>(
                (): (),
                signal: Value<VarIntField<VarInt>, M>,
                mut io: I,
            ) -> Self::Reading<I, M> {
                async move {
                    Ok($stream(StreamParts {
                        header: finish_header(StreamStart::$start, signal, &mut io).await?,
                        io,
                    }))
                }
            }
        })+
    };
}

stream_part!(
    UniStream,
    Unidirectional,
    unidirectional,
    !,
    ClientInitiatedUnidirectional,
    ServerInitiatedUnidirectional
);
stream_part!(
    BiStream,
    Bidirectional,
    bidirectional,
    UnexpectedFrameTypeError,
    ClientInitiatedBidirectional,
    ServerInitiatedBidirectional
);

/// An application error of a WebTransport data stream, before mapping it
/// into the HTTP/3 error space ([draft §4.4]).
///
/// [draft §4.4]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-4.4
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamErrorCode(u32);

impl StreamErrorCode {
    const FIRST: u64 = 0x52e4_a40f_a8db;
    const LAST: u64 = 0x52e5_ac98_3162;
    /// The error codes of HTTP/3 that carry these, and the reserved ones
    /// between them.
    const HTTP_CODES: RangeInclusive<VarInt> =
        match (VarInt::new(Self::FIRST), VarInt::new(Self::LAST)) {
            (Ok(first), Ok(last)) => first..=last,
            // invariant: both are below 2^62.
            _ => unreachable!(),
        };

    /// Wraps the 32-bit code supplied by the application.
    pub const fn new(code: u32) -> Self {
        Self(code)
    }

    /// The original application code.
    pub const fn get(self) -> u32 {
        self.0
    }

    /// Returns the application code for a RESET_STREAM or STOP_SENDING
    /// error. Reserved values and codes outside the application range
    /// return `None`. Application code zero is a valid result.
    pub fn of(code: ErrorCode) -> Option<Self> {
        let raw = code.value().get();
        if !(Self::FIRST..=Self::LAST).contains(&raw) || code.is_reserved() {
            return None;
        }
        let n = raw - Self::FIRST;
        u32::try_from(n - n / 31).ok().map(Self)
    }

    /// Maps the code into HTTP/3, skipping its reserved values.
    pub fn http_code(self) -> ErrorCode {
        let n = u64::from(self.0);
        // invariant: even the largest mapped application code fits.
        ErrorCode::new(VarInt::new(Self::FIRST + n + n / 30).expect("fits a QUIC code"))
    }
}
