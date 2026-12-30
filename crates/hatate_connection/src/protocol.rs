//! The protocol parts selected for the lifetime of a connection.
//!
//! The driver and all its handles use the same composition. A list folds
//! from left to right, starting with [`Http`]. A part implements [`Part`]
//! only for preceding selections it supports. The fold decides the request
//! forms; each part also implements [`PartStart`], which gives the settings
//! it puts in SETTINGS and takes the parameters the host gives it.

#[doc(hidden)]
pub mod request_ends;
#[doc(hidden)]
pub mod stream_ends;
#[doc(hidden)]
pub mod streams;
use crate::{
    ConnectionChoices, Http, LayerOf,
    quic::{LocalTransportError, QuicLayer},
};
use alloc::vec::Vec;
use hatate_wire::{
    Role,
    error_code::{ErrorCodePart, ErrorCodeSet},
    settings::{
        codec::SettingParameter,
        set::{SettingList as WireSettings, Settings, SettingsOf, SettingsPart},
    },
};
use nitori_driver::nitori_hetero::list::{FullList, List, NonEmpty, for_list_shapes};
use nitori_io::Value;

#[doc(hidden)]
pub use crate::{
    exclusive::take_bidirectional,
    request_stream::{CheckedHeaders, EncodedHeaders, HeadersWritten, read_response_with},
};

/// A choice of implementations and a list of protocol parts.
///
/// A choice of implementations on its own is one: HTTP/3 without
/// extensions. A host that selects extensions declares its composition with
/// [`composition!`](crate::composition!), which lists the protocol parts.
pub trait ConnectionComposition: Sized + 'static {
    /// QUIC and QPACK implementations.
    type Choices: ConnectionChoices;
    /// The ordered protocol contributions.
    type Protocol: Fold<Self::Choices, (), Output: Selection>
        + CheckTransport<LayerOf<Self::Choices>, <Self::Protocol as PartListStart>::Locals>
        + NonEmpty<Head = Http, Tail: streams::Routes<crate::LayerOf<Self::Choices>>>
        + PartListStart<
            Wires: SettingsOf<Settings: WireSettings<Setting: 'static, Slots: Unpin + 'static>>
                       + ErrorCodeSet
                       + 'static,
        > + request_ends::PartListRequestEnds<
            Ends: request_ends::RequestEnds<
                crate::LayerOf<Self::Choices>,
                crate::StreamShareOf<Self::Choices>,
            >,
        > + TrackRequestStreams<Self>
        + PartListKeeps<Self>
        + stream_ends::PartListStreamEnds<Self>
        + 'static;
    /// The composition of the driver: the driver parts of HTTP/3 and those
    /// the protocol parts bring, which [`composition!`](crate::composition!)
    /// writes.
    type Driver: crate::composition::DriverComposition<Self>;
}

/// A choice of implementations on its own selects HTTP/3 without extensions.
impl<C: ConnectionChoices> ConnectionComposition for C {
    type Choices = C;
    type Protocol = List![Http];
    type Driver = crate::composition::Http3<C>;
}

/// One protocol contribution after `Previous`. A part may constrain the host
/// choices `C` to the capabilities it needs.
pub trait Part<C: ConnectionChoices, Previous> {
    /// The combined protocol after this contribution.
    type Output;
}

/// The left fold of the selected protocol parts.
pub trait Fold<C: ConnectionChoices, Previous>: List {
    /// The result after applying every remaining contribution in order.
    type Output;
}

macro_rules! fold {
    (empty $empty:path) => {
        impl<Choices:ConnectionChoices,P> Fold<Choices,P> for $empty {type Output=P;}
    };
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident;
     ($head:ident $first:ident) $(($ty:ident $value:ident))*) => {
        impl<Choices:ConnectionChoices,P,$head:Part<Choices,P>,$($ty,)*$r:FullList> Fold<Choices,P> for $krate::list::$shape<$head,$($ty,)*$r>
        where <Self as NonEmpty>::Tail:Fold<Choices,$head::Output> {
            type Output=<<Self as NonEmpty>::Tail as Fold<Choices,$head::Output>>::Output;
        }
    };
}
for_list_shapes!(fold);

impl<C: ConnectionChoices> Part<C, ()> for Http {
    type Output = Self;
}

/// The protocol selected by a composition.
pub type Selected<C> = <<C as ConnectionComposition>::Protocol as Fold<
    <C as ConnectionComposition>::Choices,
    (),
>>::Output;

/// What one protocol part puts in the SETTINGS frame of this endpoint, and
/// what the host gives it when the connection starts.
///
/// A part names the setting types it owns ([`Wire`](Self::Wire), the part of
/// `hatate_wire` that claims them) and fills one slot for each when the
/// connection starts, from the parameters the host gives it
/// ([`Local`](Self::Local)) and the role of this endpoint. A slot left empty
/// is not written. The SETTINGS frame is the settings of HTTP/3 itself
/// followed by the filled slots of the parts, in the order of the parts, and
/// the settings read from the peer are the types of every part joined in the
/// same order ([`SettingList`]).
///
/// A part that brings a driver part to the connection
/// ([`composition!`](crate::composition!)) takes what that driver part is
/// built from out of the same parameters: [`Local`](Self::Local) divides
/// into what the slots are filled from ([`SettingsLocal`](Self::SettingsLocal))
/// and the arguments of the driver part ([`DriverArgs`](Self::DriverArgs)),
/// as its [`DivideLocal`] says. By default, for a part without a driver part,
/// all of it is for the settings and the driver arguments are `()`.
pub trait PartStart {
    /// The wire part for settings, error codes, stream starts, and frame
    /// numbers, such as `hatate_wire_extended_connect::Part`.
    type Wire: SettingsPart + ErrorCodePart;
    /// The parameters the host gives this part when the connection starts.
    type Local: Default + DivideLocal<Self::SettingsLocal, Self::DriverArgs>;
    /// Checks transport prerequisites of explicitly enabled settings, via
    /// [`CheckTransport`]. The default `()` requires no transport extensions.
    /// A part's default local parameters must always need no optional features.
    type TransportCheck = ();
    /// The parameters of [`Local`](Self::Local) that the slots are filled
    /// from: all of them by default.
    type SettingsLocal = Self::Local;
    /// The arguments of the driver part this part brings, taken from
    /// [`Local`](Self::Local): `()` by default, for a part without one.
    type DriverArgs = ();
    /// The ends of request streams this part needs: those of the QUIC layer by
    /// default, or [`AbortableRequestEnds`](request_ends::AbortableRequestEnds)
    /// for a part that aborts requests
    /// ([`ConnectionDriver::abort_request_end`]), whose layer shares them.
    /// Such a part sets [`TrackRequestStreams::TRACKS`]: without it the
    /// connection does not learn when the application is done with an end,
    /// and keeps nothing.
    #[doc(hidden)]
    type RequestEnds: request_ends::JoinRequestEnds = request_ends::ExclusiveRequestEnds;
    /// The slots of the setting types of [`Wire`](Self::Wire) for an endpoint
    /// in `role`: a `None` slot is left out of SETTINGS.
    fn local_slots(
        local: Self::SettingsLocal,
        role: Role,
    ) -> <<Self::Wire as SettingsPart>::Settings as WireSettings>::Slots;
}

/// How the parameters the host gives a protocol part divide into what its
/// settings are filled from (`S`) and the arguments of its driver part (`D`):
/// see [`PartStart`]. Every type divides into all of itself for the
/// settings and `()` for the driver part.
pub trait DivideLocal<S, D> {
    /// The two shares of `self`.
    fn divide_local(self) -> DividedLocal<S, D>;
}

impl<A> DivideLocal<A, ()> for A {
    fn divide_local(self) -> DividedLocal<A, ()> {
        DividedLocal {
            settings: self,
            driver_args: (),
        }
    }
}

/// The parameters of a protocol part, divided ([`DivideLocal`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DividedLocal<S, D> {
    /// What the slots of its settings are filled from
    /// ([`PartStart::SettingsLocal`]).
    pub settings: S,
    /// The arguments of its driver part ([`PartStart::DriverArgs`]).
    pub driver_args: D,
}

/// HTTP/3 itself: `hatate_wire::Part` claims the settings of RFC 9114 and
/// RFC 9204. The connection fills its slots from its configuration when it
/// opens the control stream, so this part fills none.
impl PartStart for Http {
    type Wire = hatate_wire::Part;
    type Local = ();
    fn local_slots(
        (): (),
        _role: Role,
    ) -> <<hatate_wire::Part as SettingsPart>::Settings as WireSettings>::Slots {
        <<hatate_wire::Part as SettingsPart>::Settings as WireSettings>::empty()
    }
}

/// The [`PartStart`] of every part of a list, gathered. It is implemented
/// for every list of parts that all implement [`PartStart`].
pub trait PartListStart: List {
    /// The [`PartStart::Local`] of every part, in the order of the parts:
    /// the list the host gives to
    /// [`ConnectionDriver::with_settings`](crate::ConnectionDriver::with_settings).
    type Locals: List;
    /// The [`PartStart::Wire`] of every part, in the order of the parts.
    type Wires: List;
    /// The [`PartStart::DriverArgs`] of every part, in the order of the
    /// parts.
    #[doc(hidden)]
    type DriverArgs: List;
    /// The default [`PartStart::Local`] of every part.
    fn default_locals() -> Self::Locals;
    /// Divides the parameters of every part, adds the filled slots of every
    /// part to `out`, in the order of the parts, and gives the arguments of
    /// their driver parts.
    #[doc(hidden)]
    fn local_parameters(
        locals: Self::Locals,
        role: Role,
        out: &mut Vec<SettingParameter>,
    ) -> Self::DriverArgs;
}

/// The settings of one part as parameters, and the arguments of its driver
/// part.
fn push_parameters<P: PartStart>(
    local: P::Local,
    role: Role,
    out: &mut Vec<SettingParameter>,
) -> P::DriverArgs {
    type Of<P> = <<P as PartStart>::Wire as SettingsPart>::Settings;
    let DividedLocal {
        settings,
        driver_args,
    } = local.divide_local();
    let slots = P::local_slots(settings, role);
    out.extend(
        <Of<P> as WireSettings>::present(&slots)
            .iter()
            .map(|setting| {
                let (identifier, value) = <Of<P> as WireSettings>::fields(setting);
                SettingParameter {
                    identifier: Value {
                        value: identifier,
                        metadata: (),
                    },
                    value: Value {
                        value,
                        metadata: (),
                    },
                }
            }),
    );
    driver_args
}

/// Checks part parameters against this endpoint's QUIC handshake before
/// building SETTINGS, driver arguments or queues. A list visits the parts
/// in composition order, borrowing their parameters in place.
pub trait CheckTransport<Y: QuicLayer, Local> {
    /// # Errors
    ///
    /// Returns the first missing transport parameter or layer failure.
    fn check_transport(layer: &Y, local: &Local) -> Result<(), LocalTransportError<Y::Error>>;
}

impl<Y: QuicLayer, Local> CheckTransport<Y, Local> for () {
    fn check_transport(_: &Y, _: &Local) -> Result<(), LocalTransportError<Y::Error>> {
        Ok(())
    }
}

macro_rules! part_list_settings {
    (empty $empty:path) => {
        impl<Y: QuicLayer> CheckTransport<Y, $empty> for $empty {
            fn check_transport(_: &Y, _: &$empty) -> Result<(), LocalTransportError<Y::Error>> {
                Ok(())
            }
        }

        impl PartListStart for $empty {
            type Locals = $empty;
            type Wires = $empty;
            type DriverArgs = $empty;
            fn default_locals() -> $empty {
                $empty
            }
            fn local_parameters(_: $empty, _: Role, _: &mut Vec<SettingParameter>) -> $empty {
                $empty
            }
        }
    };
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident;
     ($head:ident $first:ident) $(($ty:ident $value:ident))*) => {
        impl<Layer: QuicLayer, $head: PartStart, $($ty: PartStart,)* $r: FullList + PartListStart>
            CheckTransport<Layer, $krate::list::$shape<$head::Local, $($ty::Local,)* $r::Locals>>
            for $krate::list::$shape<$head, $($ty,)* $r>
        where
            $r::Locals: FullList,
            $head::TransportCheck: CheckTransport<Layer, $head::Local>,
            $($ty::TransportCheck: CheckTransport<Layer, $ty::Local>,)*
            $r: CheckTransport<Layer, $r::Locals>,
        {
            fn check_transport(
                layer: &Layer,
                locals: &$krate::list::$shape<$head::Local, $($ty::Local,)* $r::Locals>,
            ) -> Result<(), LocalTransportError<Layer::Error>> {
                let $krate::list::$shape($first, $($value,)* $tail) = locals;
                $head::TransportCheck::check_transport(layer, $first)?;
                $($ty::TransportCheck::check_transport(layer, $value)?;)*
                $r::check_transport(layer, $tail)
            }
        }

        impl<$head: PartStart, $($ty: PartStart,)* $r: FullList + PartListStart>
            PartListStart for $krate::list::$shape<$head, $($ty,)* $r>
        where
            $r::Wires: FullList,
            $r::Locals: FullList,
            $r::DriverArgs: FullList,
        {
            type Locals = $krate::list::$shape<$head::Local, $($ty::Local,)* $r::Locals>;
            type Wires = $krate::list::$shape<$head::Wire, $($ty::Wire,)* $r::Wires>;
            type DriverArgs =
                $krate::list::$shape<$head::DriverArgs, $($ty::DriverArgs,)* $r::DriverArgs>;
            fn default_locals() -> Self::Locals {
                $krate::list::$shape(
                    $head::Local::default(),
                    $($ty::Local::default(),)*
                    $r::default_locals(),
                )
            }
            fn local_parameters(
                locals: Self::Locals,
                role: Role,
                out: &mut Vec<SettingParameter>,
            ) -> Self::DriverArgs {
                let $krate::list::$shape($first, $($value,)* $tail) = locals;
                $krate::list::$shape(
                    push_parameters::<$head>($first, role, out),
                    $(push_parameters::<$ty>($value, role, out),)*
                    $r::local_parameters($tail, role, out),
                )
            }
        }
    };
}
for_list_shapes!(part_list_settings);

/// The parameters of the parts of the composition `T`, in the order of the
/// parts. Start with [`ConnectionDriver::default_locals`](crate::ConnectionDriver::default_locals),
/// configure individual parts with [`Self::part_mut`], and pass the result to
/// [`ConnectionDriver::with_settings`](crate::ConnectionDriver::with_settings).
pub struct PartLocals<T: ConnectionComposition>(pub <T::Protocol as PartListStart>::Locals);
impl<T: ConnectionComposition> PartLocals<T> {
    /// Borrows the configuration of `P` exclusively. The protocol determines the slot.
    pub fn part_mut<P: PartStart, I>(&mut self) -> &mut P::Local
    where
        T::Protocol: positions::Position<positions::ByNumber<P>, Index = I>
            + positions::ListSlot<I, Item = P>,
        <T::Protocol as PartListStart>::Locals: positions::ListSlot<I, Item = P::Local>,
    {
        positions::ListSlot::<I>::slot_mut(&mut self.0)
    }
}
impl<T: ConnectionComposition> Default for PartLocals<T> {
    fn default() -> Self {
        Self(T::Protocol::default_locals())
    }
}

/// A setting of the composition `T` as the SETTINGS frame holds it.
pub(crate) type FrameSetting<T> =
    hatate_wire::settings::Setting<<SettingList<T> as WireSettings>::Setting>;

/// The arguments of the driver parts the protocol parts of the composition
/// `T` bring, one for every protocol part, in the order of the parts
/// ([`PartStart::DriverArgs`]).
#[doc(hidden)]
pub type PartDriverArgs<T> = <<T as ConnectionComposition>::Protocol as PartListStart>::DriverArgs;

/// The settings the protocol parts put in this endpoint's SETTINGS: as the
/// frame holds them, and as slots to read them back.
pub(crate) struct LocalSettings<T: ConnectionComposition> {
    pub(crate) table: Settings<SettingList<T>>,
    pub(crate) frame: Vec<FrameSetting<T>>,
}

/// What the parameters the host gives the protocol parts of `T` start: the
/// settings of this endpoint, and the driver parts of the protocol parts.
pub(crate) struct StartedParts<T: ConnectionComposition> {
    pub(crate) settings: LocalSettings<T>,
    pub(crate) driver_args: PartDriverArgs<T>,
}

/// The settings every part of `T` fills from `locals` for an endpoint in
/// `role`, and the arguments of their driver parts.
pub(crate) fn start_parts<T: ConnectionComposition>(
    locals: PartLocals<T>,
    role: Role,
) -> StartedParts<T> {
    let mut parameters = Vec::new();
    let driver_args = T::Protocol::local_parameters(locals.0, role, &mut parameters);
    let mut table = Settings::new();
    let frame = parameters
        .into_iter()
        .map(|parameter| {
            table
                .insert(parameter)
                // invariant: `insert` fails only for an identifier that
                // occurs twice or a value the claiming type rejects. The
                // identifiers of the parts' types are distinct: the
                // `CLAIMS_VALID` check in `Settings::new` above is
                // evaluated when this function is instantiated. A slot's
                // value was built by its type, and `KeyedSetting` requires
                // that construction and reading apply the same rules, so
                // the type accepts it.
                .unwrap_or_else(|_| unreachable!("the slots hold valid settings of distinct types"))
        })
        .collect();
    StartedParts {
        settings: LocalSettings { table, frame },
        driver_args,
    }
}

/// A direction of a QUIC stream at this endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StreamSide {
    /// This endpoint reads what its peer sends.
    Receive,
    /// This endpoint writes what its peer receives.
    Send,
}

#[doc(hidden)]
pub use crate::request_record::{ContentField, RequestAbortHandle};

mod track;
pub use track::{RequestAbort, SettledRequestHead, TrackRequestStreams};

pub(crate) mod positions;

mod kept;
pub use kept::{FindPartKept, PartKeeps, PartListKeeps};

/// A completed selection of protocol parts: the request forms they add to
/// HTTP/3, and how the settings of the two endpoints gate them.
pub trait Selection: Sized + 'static {
    /// Whether the settings this endpoint sent allow the peer to send the
    /// request forms the selection adds, extended CONNECT ([RFC 9220]).
    ///
    /// [RFC 9220]: https://www.rfc-editor.org/rfc/rfc9220.html
    fn advertises_extended_connect<L: WireSettings>(_sent: &Settings<L>) -> bool {
        false
    }
    /// Whether the peer's settings allow this endpoint to send extended
    /// CONNECT requests.
    fn peer_permits_extended_connect<L: WireSettings>(_peer: &Settings<L>) -> bool {
        false
    }
}

impl Selection for Http {}

// The extension contributes no frame or stream kinds.
pub(crate) type WireParts = List![hatate_wire::Part];
/// The setting types of the composition `T`: those of every part, joined in
/// the order of the parts, starting with HTTP/3's own.
pub type SettingList<T> =
    <<<T as ConnectionComposition>::Protocol as PartListStart>::Wires as SettingsOf>::Settings;

mod request;
pub(crate) use request::retain;
pub use request::{
    AuthorityData, ReadRequest, RequestInfo, SendRequest, Storage, ValueErrors, WireRequest,
};

/// Select the ordinary fields a semantic head can send over HTTP/3.
///
/// Those of a request lose their Host line when the target has an authority,
/// which `:authority` gives, and when the line is empty: HTTP/1.1 writes an
/// empty one for a target without an authority ([RFC 9112 §3.2]), where
/// HTTP/3 allows none ([RFC 9114 §4.3.1]).
///
/// [RFC 9112 §3.2]: https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2
/// [RFC 9114 §4.3.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1
pub fn fields_for_http3(
    fields: &iku_semantics::field::FieldSection,
    request: bool,
    has_authority: bool,
) -> iku_semantics::field::FieldSection {
    use iku_semantics::{
        connection::remove_connection_specific, field::FieldName, host::HostField,
        te::has_member_other_than_trailers,
    };

    let mut filtered = fields.clone();
    remove_connection_specific(&mut filtered);
    if request
        && (has_authority || matches!(HostField::from_fields(fields), Ok(Some(HostField::Empty))))
    {
        filtered.remove_all(&FieldName::HOST);
    }
    if !request || !fields.contains(&FieldName::TE) || has_member_other_than_trailers(fields) {
        return filtered;
    }
    // Filtering removes every occurrence of a name or keeps all of them.
    // Merge permitted TE lines back at their original positions, preserving
    // the indexing policy of each occurrence.
    let mut kept = filtered.into_iter().peekable();
    fields
        .iter()
        .filter_map(|line| {
            if line.name == FieldName::TE {
                Some(line.clone())
            } else {
                kept.next_if(|next| next.name == line.name)
            }
        })
        .collect()
}
