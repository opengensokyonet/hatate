//! The settings that give the initial limits of session flow control
//! ([draft §5.5], [draft §9.2]).
//!
//! They limit a session only once both endpoints have sent a value above zero
//! for at least one of the three ([draft §5.1]). Until then an absent setting or
//! a zero does not restrict the peer.
//!
//! [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
//! [draft §5.5]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.5
//! [draft §9.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-9.2
use hatate_wire::settings::KeyedSetting;
use sakuya_var_int::{VarInt, VarIntField};
use snafu::Snafu;

/// The most streams of one direction type that a session can have in total:
/// 2^60, since no stream ID past that count can be encoded ([draft §5.6.2]).
///
/// [draft §5.6.2]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.6.2
const MAX_STREAMS: u64 = 1 << 60;

// The two settings differ in the direction of the streams they count and in
// nothing else.
macro_rules! initial_max_streams {
    ($name:ident, $identifier:literal, $description:literal, $section:literal) => {
        #[doc = $description]
        /// This many streams the peer may open in each WebTransport session
        /// before it receives a WT_MAX_STREAMS capsule there. Absent is 0. The
        /// limit applies only if both endpoints sent a value above zero for at
        /// least one of the flow control settings ([draft §5.1]).
        ///
        /// [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
        ///
        /// A value read from the peer can be above 2^60, the most that a
        /// session can have: the draft does not say what the receiver does with
        /// it, and reading does not reject it.
        ///
        #[doc = concat!("[draft §", $section, "]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-", $section)]
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $name {
            value: VarIntField<VarInt>,
        }

        impl $name {
            /// The setting with `value` in its shortest encoding.
            ///
            /// # Errors
            ///
            /// [`WtInitialMaxStreamsError`] if `value` is above 2^60.
            pub fn new(value: VarInt) -> Result<Self, WtInitialMaxStreamsError> {
                if value.get() > MAX_STREAMS {
                    return Err(WtInitialMaxStreamsError { value });
                }
                Ok(Self {
                    value: VarIntField::shortest(value),
                })
            }

            /// The value as it is on the wire.
            pub const fn value(&self) -> VarIntField<VarInt> {
                self.value
            }
        }

        impl KeyedSetting for $name {
            type ValueError = !;
            const IDENTIFIER: VarInt = VarInt::from_u32($identifier);

            fn from_value(value: VarIntField<VarInt>) -> Result<Self, !> {
                Ok(Self { value })
            }

            fn value(&self) -> VarIntField<VarInt> {
                self.value
            }
        }
    };
}

initial_max_streams!(
    WtInitialMaxStreamsUni,
    0x2b64,
    "SETTINGS_WT_INITIAL_MAX_STREAMS_UNI (0x2b64): the initial limit of unidirectional streams ([draft §5.5.1]).",
    "5.5.1"
);
initial_max_streams!(
    WtInitialMaxStreamsBidi,
    0x2b65,
    "SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI (0x2b65): the initial limit of bidirectional streams ([draft §5.5.2]).",
    "5.5.2"
);

/// An endpoint is not to offer more than 2^60 streams of one direction type,
/// as no stream ID past that count can be encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("an initial limit of {value} streams exceeds 2^60"))]
pub struct WtInitialMaxStreamsError {
    value: VarInt,
}

impl WtInitialMaxStreamsError {
    /// The rejected value, above 2^60.
    pub const fn value(&self) -> VarInt {
        self.value
    }
}

/// SETTINGS_WT_INITIAL_MAX_DATA (0x2b61): the initial limit of a session's
/// data ([draft §5.5.3]).
///
/// This many bytes the peer may send on the streams of each WebTransport
/// session, their headers excluded, before it receives a WT_MAX_DATA capsule
/// there. Absent is 0. Every value is valid. The limit applies only if both
/// endpoints sent a value above zero for at least one of the flow control
/// settings ([draft §5.1]).
///
/// [draft §5.1]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.1
/// [draft §5.5.3]: https://datatracker.ietf.org/doc/html/draft-ietf-webtrans-http3-17#section-5.5.3
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WtInitialMaxData {
    value: VarIntField<VarInt>,
}

impl WtInitialMaxData {
    /// The setting with `value` in its shortest encoding.
    pub fn new(value: VarInt) -> Self {
        Self {
            value: VarIntField::shortest(value),
        }
    }

    /// The value as it is on the wire.
    pub const fn value(&self) -> VarIntField<VarInt> {
        self.value
    }
}

impl KeyedSetting for WtInitialMaxData {
    type ValueError = !;
    const IDENTIFIER: VarInt = VarInt::from_u32(0x2b61);

    fn from_value(value: VarIntField<VarInt>) -> Result<Self, !> {
        Ok(Self { value })
    }

    fn value(&self) -> VarIntField<VarInt> {
        self.value
    }
}
