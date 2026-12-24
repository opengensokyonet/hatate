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
pub mod streams;
use crate::{
    ConnectionChoices, ConnectionDriver, Http, quic::StreamId, shared::Operate as _, wakes::Wakes,
};
use alloc::vec::Vec;
use core::task::Waker;
use hatate_wire::{
    Role,
    error_code::{ErrorCodePart, ErrorCodeSet},
    settings::{
        codec::SettingParameter,
        set::{SettingList as WireSettings, Settings, SettingsOf, SettingsPart},
    },
};
use iku_semantics::status::StatusCode;
use nitori_driver::nitori_hetero::list::{FullList, List, NonEmpty, for_list_shapes};
use nitori_io::Value;

#[doc(hidden)]
pub use crate::{exclusive::take_bidirectional, request_reader::read_response_with};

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

macro_rules! part_list_settings {
    (empty $empty:path) => {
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
/// parts: the type of the list the host gives to
/// [`ConnectionDriver::with_settings`](crate::ConnectionDriver::with_settings).
pub type PartLocals<T> = <<T as ConnectionComposition>::Protocol as PartListStart>::Locals;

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
    let driver_args = T::Protocol::local_parameters(locals, role, &mut parameters);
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

/// A server took the final response for encoding, or a client decoded it.
#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct FinalResponse<'a> {
    /// The request whose response has reached this point.
    pub stream: StreamId,
    /// The side handling this response.
    pub side: StreamSide,
    /// The final status code.
    pub status: StatusCode,
    pub(crate) request: &'a crate::request_record::RequestRecord,
}

impl FinalResponse<'_> {
    /// Used only by a part whose later input can still abort the request.
    pub fn abort_handle(self) -> RequestAbortHandle {
        self.request.abort_handle()
    }
}

/// Why an extension stopped a request stream.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestAbort {
    /// A datagram arrived for a request without datagram semantics.
    DatagramWithoutSemantics,
}

impl RequestAbort {
    pub(crate) const fn code(self) -> hatate_wire::error_code::ErrorCode {
        match self {
            Self::DatagramWithoutSemantics => hatate_wire_datagram::H3_DATAGRAM_ERROR,
        }
    }
}

/// What a protocol part is told of the request streams of the application:
/// for a part that keeps something of each stream, such as the HTTP
/// datagrams that come for it. Every part implements it; a part that keeps
/// nothing implements it empty, which is the default of every method. The
/// list of the parts of a composition tells each part in turn. Not stable.
///
/// The connection tells the parts from its handles and from the readers
/// and writers of the streams, while they borrow it
/// ([`SharedConnection::with`](crate::SharedConnection::with)): a method
/// reaches what its part keeps through
/// [`ConnectionDriver::lend`](crate::ConnectionDriver::lend), and does not
/// borrow the shared connection again.
#[doc(hidden)]
pub trait TrackRequestStreams<T: ConnectionComposition> {
    /// Whether the part tracks requests, including any rights it shares.
    /// When no part tracks requests, the connection skips notifications
    /// and exclusivity queries without borrowing the driver.
    const TRACKS: bool = false;

    /// What the part leaves to do when nothing borrows the connection,
    /// besides wakers: dropping it does that. Such as resetting a stream, for
    /// the QUIC layer may wake the tasks that wait on the stream there and
    /// then.
    type Later: Default = ();

    /// Whether this part leaves the complete end of `stream` as the only
    /// holder of the right to operate `side`. A part that can give out
    /// independent handles sets [`TRACKS`](Self::TRACKS) and accounts for
    /// them here, including after connection end. This query must not
    /// acquire a handle or change the request's state.
    fn is_exclusive(
        _driver: &mut ConnectionDriver<T>,
        _stream: StreamId,
        _side: StreamSide,
    ) -> bool {
        true
    }

    /// The application took over the request stream `stream`: a server
    /// accepted it, or a client opened it.
    fn delivered(_driver: &mut ConnectionDriver<T>, _stream: StreamId) {}

    /// The reader now lends DATA segments and can no longer issue new
    /// handles for an extension. Previously issued handles remain valid.
    /// The HTTP receiving direction may still be open.
    fn reader_converted(_driver: &mut ConnectionDriver<T>, _stream: StreamId) {}

    /// The `side` of the request stream `stream` closed, as far as the
    /// application is concerned: its reader read it to its end, stopped it,
    /// gave it up or was dropped, or the peer reset it; its writer finished
    /// it, reset it, gave it up or was dropped.
    fn side_closed(_driver: &mut ConnectionDriver<T>, _stream: StreamId, _side: StreamSide) {}

    /// The application no longer holds the reader or the writer of the
    /// request stream `stream`, as `side` names it: it was dropped, or a
    /// method that consumes it is done with it, whatever the method did to
    /// the stream. Told after the side closed
    /// ([`side_closed`](Self::side_closed)); a side may close well before,
    /// while the application still holds its reader or writer.
    fn released(_driver: &mut ConnectionDriver<T>, _stream: StreamId, _side: StreamSide) {}

    /// An operation of the reader or the writer of the request stream
    /// `stream`, as `side` names it, waits, and its task is woken with
    /// `waker`. A part that aborts that side later
    /// ([`RequestAbortHandle::abort`]) wakes the last one it was given, so
    /// that the operation does not wait on for the peer. Returns whether the
    /// part keeps the waker: it is then told once the operation is over
    /// ([`waits_no_more`](Self::waits_no_more)).
    fn waits(
        _driver: &mut ConnectionDriver<T>,
        _stream: StreamId,
        _side: StreamSide,
        _waker: &Waker,
    ) -> bool {
        false
    }

    /// The operation whose waker a part kept in [`waits`](Self::waits)
    /// completed or was dropped: the part drops the waker.
    fn waits_no_more(_driver: &mut ConnectionDriver<T>, _stream: StreamId, _side: StreamSide) {}

    /// Each part sees the final response. Return the reason for an
    /// immediate abort of the side handling it. A part that may later
    /// stop an end keeps a [`RequestAbortHandle`] for that purpose.
    fn final_response(
        _driver: &mut ConnectionDriver<T>,
        _response: FinalResponse<'_>,
    ) -> Option<RequestAbort> {
        None
    }

    /// The connection ended: the tasks of the application that wait on the
    /// part are woken to find it.
    fn connection_ended(_driver: &mut ConnectionDriver<T>) {}

    /// The operation that borrowed the connection is over: the part moves the
    /// wakers it is done with into `wakes`, to be woken and dropped when
    /// nothing borrows the connection. A part never does either itself, as
    /// both may run code of the application that borrows the connection. It
    /// keeps them until then in the
    /// [`Wakes`](crate::driver_declarations::Wakes) that
    /// [`ConnectionStart::wakes`](crate::driver_declarations::ConnectionStart::wakes)
    /// gives. Called only when [`TRACKS`](Self::TRACKS) is set.
    fn collect_wakes(_driver: &mut ConnectionDriver<T>, _wakes: &mut Wakes) {}

    /// The same for what the part left for [`Later`](Self::Later), which it
    /// told with
    /// [`Wakes::note_later`](crate::driver_declarations::Wakes::note_later).
    /// `later` may already have some of an earlier operation.
    fn collect_later(_driver: &mut ConnectionDriver<T>, _later: &mut Self::Later) {}
}

/// HTTP/3 itself keeps nothing of the request streams beyond the core.
impl<T: ConnectionComposition> TrackRequestStreams<T> for Http {}

// HTTP/3 checked the original QUIC ends before taking them over. Only
// the parts can share additional rights while the application holds a
// complete end.
pub(crate) fn request_end_is_exclusive<S: crate::SharedConnection>(
    shared: &S,
    stream: StreamId,
    side: StreamSide,
) -> bool {
    !ConnectionDriver::<S::Composition>::TRACKS
        || shared.operate(|driver| {
            <S::Composition as ConnectionComposition>::Protocol::is_exclusive(driver, stream, side)
        })
}

mod kept;
pub use kept::{FindPartKept, PartKeeps, PartListKeeps};

macro_rules! track_request_streams {
    (empty $empty:path) => {
        impl<T: ConnectionComposition> TrackRequestStreams<T> for $empty {}
    };
    (segment $krate:ident::list::$shape:ident; $r:ident $tail:ident;
     ($head:ident $first:ident) $(($ty:ident $value:ident))*) => {
        impl<
            T: ConnectionComposition,
            $head: TrackRequestStreams<T>,
            $($ty: TrackRequestStreams<T>,)*
            $r: FullList + TrackRequestStreams<T>,
        > TrackRequestStreams<T> for $krate::list::$shape<$head, $($ty,)* $r>
        {
            const TRACKS: bool = $head::TRACKS $(|| $ty::TRACKS)* || $r::TRACKS;
            type Later = ($head::Later, $($ty::Later,)* $r::Later);
            fn is_exclusive(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) -> bool {
                $head::is_exclusive(driver, stream, side)
                    $(&& $ty::is_exclusive(driver, stream, side))*
                    && $r::is_exclusive(driver, stream, side)
            }
            fn delivered(driver: &mut ConnectionDriver<T>, stream: StreamId) {
                $head::delivered(driver, stream);
                $($ty::delivered(driver, stream);)*
                $r::delivered(driver, stream);
            }
            fn reader_converted(driver: &mut ConnectionDriver<T>, stream: StreamId) {
                $head::reader_converted(driver, stream);
                $($ty::reader_converted(driver, stream);)*
                $r::reader_converted(driver, stream);
            }
            fn side_closed(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) {
                $head::side_closed(driver, stream, side);
                $($ty::side_closed(driver, stream, side);)*
                $r::side_closed(driver, stream, side);
            }
            fn released(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) {
                $head::released(driver, stream, side);
                $($ty::released(driver, stream, side);)*
                $r::released(driver, stream, side);
            }
            fn waits(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide, waker: &Waker) -> bool {
                // Every part gets the waker, whichever of them keep it.
                $head::waits(driver, stream, side, waker)
                    $(| $ty::waits(driver, stream, side, waker))*
                    | $r::waits(driver, stream, side, waker)
            }
            fn waits_no_more(driver: &mut ConnectionDriver<T>, stream: StreamId, side: StreamSide) {
                $head::waits_no_more(driver, stream, side);
                $($ty::waits_no_more(driver, stream, side);)*
                $r::waits_no_more(driver, stream, side);
            }
            fn final_response(
                driver: &mut ConnectionDriver<T>,
                response: FinalResponse<'_>,
            ) -> Option<RequestAbort> {
                // Tell every part. Only the first reason is reported.
                $head::final_response(driver, response)
                    $(.or($ty::final_response(driver, response)))*
                    .or($r::final_response(driver, response))
            }
            fn connection_ended(driver: &mut ConnectionDriver<T>) {
                $head::connection_ended(driver);
                $($ty::connection_ended(driver);)*
                $r::connection_ended(driver);
            }
            fn collect_wakes(driver: &mut ConnectionDriver<T>, wakes: &mut Wakes) {
                $head::collect_wakes(driver, wakes);
                $($ty::collect_wakes(driver, wakes);)*
                $r::collect_wakes(driver, wakes);
            }
            fn collect_later(driver: &mut ConnectionDriver<T>, later: &mut Self::Later) {
                let ($first, $($value,)* rest) = later;
                $head::collect_later(driver, $first);
                $($ty::collect_later(driver, $value);)*
                $r::collect_later(driver, rest);
            }
        }
    };
}
for_list_shapes!(track_request_streams);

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
