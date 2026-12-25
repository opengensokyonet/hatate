//! What a host writes to compose a connection with extensions
//! ([`composition!`](crate::composition!)), and the steps of what that
//! writes.

/// Declares the composition of a connection: the host's type `Mine`, its
/// choices of implementations, and its protocol parts in protocol order,
/// each by the path of its type, starting with [`Http`](crate::Http):
///
/// ```
/// use hatate_connection::{
///     ConnectionConfig, ConnectionDriver, Http, LayerChoices,
///     test_support::{MemoryLayer, memory_layers},
/// };
/// use hatate_wire::Role;
/// use nitori_driver::nitori_hetero::list::list;
///
/// /// HTTP/3, listed as the only part.
/// struct Mine;
/// hatate_connection::composition!(impl for Mine: LayerChoices<MemoryLayer>, [Http]);
///
/// let (_, layer) = memory_layers();
/// let driver = ConnectionDriver::<Mine>::with_settings(
///     layer,
///     Role::Server,
///     ConnectionConfig::default(),
///     list![()],
/// );
/// ```
///
/// An extension such as `hatate_connection_extended_connect` is listed after
/// `Http` by the path of its part (`[Http, extended_connect::Part]`), and the
/// parameters list its settings in the same place
/// (`list![(), extended_connect::Settings::default()]`).
///
/// It implements [`ConnectionComposition`](crate::ConnectionComposition) for
/// `Mine`, a local type of the host that is not itself a choice of
/// implementations: the choices are the given ones, and the protocol parts
/// ([`Protocol`](crate::ConnectionComposition::Protocol)) are the listed
/// ones, which fold from left to right. A connection of `Mine` is made with
/// [`ConnectionDriver::<Mine>::new`](crate::ConnectionDriver::new),
/// [`with_config`](crate::ConnectionDriver::with_config) or
/// [`with_settings`](crate::ConnectionDriver::with_settings), which takes the
/// parameters of the parts in the same order. A host that selects no
/// extension uses its choices as the composition directly.
///
/// Use a dedicated local type for `Mine`. The macro also implements
/// `nitori_driver::call::Composition` and the accompanying driver traits
/// for it. A separate driver composition on the same type would conflict.
///
/// The driver of the connection is composed of the driver parts of HTTP/3
/// and those the listed parts bring, in the order of the parts. A protocol
/// part brings one or none, and builds it from its share of its parameters
/// ([`PartStart::DriverArgs`](crate::protocol::PartStart::DriverArgs)),
/// which [`with_settings`](crate::ConnectionDriver::with_settings) divides
/// ([`DivideLocal`](crate::protocol::DivideLocal)).
///
/// # What a protocol part provides
///
/// Besides the type of the part, which implements `#[derive(Numbered)]`,
/// [`protocol::Part`](crate::protocol::Part),
/// [`PartStart`](crate::protocol::PartStart),
/// [`PartKeeps`](crate::protocol::PartKeeps),
/// [`TrackRequestStreams`](crate::protocol::TrackRequestStreams),
/// [`PartStreamEnds`](crate::protocol::stream_ends::PartStreamEnds) and
/// [`Selection`](crate::protocol::Selection), a hidden macro of the same name
/// at the same path (`pub use __my_part_entry as Part;`): it is called with
/// `[next] [state]` and calls `next! { state [ext { decls } [driver]] }`,
/// where `decls` are the items the composition needs in scope for the
/// driver part, such as `use` of its declarations, and `driver` is the type
/// of the driver part with `T` for the composition, or nothing for a part
/// without one. A driver part is a nitori part (`part!` with `pub impl`)
/// whose components and calls are on the connection node `Connection<T>`
/// and export their needs (`#[export_needs(export)]`); the composition finds
/// the declarations of all of them by name, so `decls` brings them in scope
/// (`#[reexport_declarations]`), as `hatate_connection::driver_declarations`
/// does those of HTTP/3. A part of another package writes its `decls` as
/// `use $crate::declarations::*;` of a module that holds only those
/// re-exports, not of the root module of its package. A handle reaches the components of its driver part
/// by borrowing them from the connection node: a handle does it with
/// [`ConnectionHandle::lend_connection`](crate::ConnectionHandle::lend_connection)
/// and
/// [`ConnectionHandle::lend_connection_with`](crate::ConnectionHandle::lend_connection_with).
///
/// # Mistakes the compiler reports
///
/// A part listed without a hidden macro of the same name at the same path
/// fails with "cannot find macro" at the path as the host wrote it. A part
/// is written as the path of its type without generic arguments: the macro
/// refuses anything else with "write each part as the path of its type".
/// The host's type `Mine` is not generic either.
#[macro_export]
macro_rules! composition {
    (impl for $c:ty: $t:ty, [$($parts:tt)*]) => {
        $crate::__composition! { @next [[$c] [$t]] [[] [] [] [[] []]] [$($parts)*] }
    };
}

/// The steps of [`composition!`]: ask each part for its entry in turn, then
/// write the composition.
///
/// The accumulator is `[[base] [extension paths] [decls] [[driver parts]
/// [plan]]]`, where the plan has one `keep` or `drop` for each extension:
/// whether it brings a driver part, which takes its driver arguments.
#[doc(hidden)]
#[macro_export]
macro_rules! __composition {
    // An extension states its requirements once. Its operations can use
    // the bounds through the private trait, and every composition meeting
    // them gets the implementation without registering with the host.
    (@capability $(#[$attr:meta])* trait $name:ident: $requirements:path) => {
        $(#[$attr])*
        trait $name: $requirements {}

        #[diagnostic::do_not_recommend]
        impl<T: $crate::ConnectionComposition> $name for T where Self: $requirements {}
    };

    // Ask the next part for its entry.
    (@next $h:tt $acc:tt [:: $($seg:ident)::+ $(, $($rest:tt)*)?]) => {
        :: $($seg)::+! {
            [$crate::__composition] [@got $h $acc [:: $($seg)::+] [$($($rest)*)?]]
        }
    };
    (@next $h:tt $acc:tt [$($seg:ident)::+ $(, $($rest:tt)*)?]) => {
        $($seg)::+! {
            [$crate::__composition] [@got $h $acc [$($seg)::+] [$($($rest)*)?]]
        }
    };
    (@next $h:tt [[] $($acc:tt)*] []) => {
        ::core::compile_error!("composition!: the parts do not list `Http`");
    };
    (@next $h:tt $acc:tt []) => {
        $crate::__composition! { @write $h $acc }
    };
    (@next $h:tt $acc:tt [$($other:tt)*]) => {
        ::core::compile_error!("composition!: write each part as the path of its type");
    };

    // HTTP/3 first, and the extensions after it.
    (@got $h:tt [[] $paths:tt $decls:tt $drivers:tt] $path:tt $rest:tt [base]) => {
        $crate::__composition! { @next $h [$path $paths $decls $drivers] $rest }
    };
    (@got $h:tt [[$($base:tt)+] $($acc:tt)*] $path:tt $rest:tt [base]) => {
        ::core::compile_error!("composition!: `Http` is listed twice");
    };
    (@got $h:tt [[] $($acc:tt)*] $path:tt $rest:tt [ext $($entry:tt)*]) => {
        ::core::compile_error!("composition!: the parts start with `Http`");
    };
    (
        @got $h:tt [$base:tt [$($paths:tt)*] [$($decls:tt)*] [[$($drivers:tt)*] [$($plan:tt)*]]]
        [$($path:tt)+] $rest:tt [ext { $($decl:tt)* } []]
    ) => {
        $crate::__composition! {
            @next $h [
                $base [$($paths)* , $($path)+] [$($decls)* $($decl)*]
                [[$($drivers)*] [$($plan)* drop]]
            ] $rest
        }
    };
    (
        @got $h:tt [$base:tt [$($paths:tt)*] [$($decls:tt)*] [[$($drivers:tt)*] [$($plan:tt)*]]]
        [$($path:tt)+] $rest:tt [ext { $($decl:tt)* } [$($driver:tt)+]]
    ) => {
        $crate::__composition! {
            @next $h [
                $base [$($paths)* , $($path)+] [$($decls)* $($decl)*]
                [[$($drivers)* , $($driver)+] [$($plan)* keep]]
            ] $rest
        }
    };
    (
        @write [[$c:ty] [$t:ty]]
        [[$($base:tt)+] [$($paths:tt)*] [$($decls:tt)*] [[$($drivers:tt)*] [$($plan:tt)*]]]
    ) => {
        const _: () = {
            // The host's names, resolved where the host wrote them; the
            // driver's declarations are in scope of the block below only.
            type __HatateHost = $c;
            type __HatateChoices = $t;
            type __HatateProtocol = $crate::driver_declarations::List![$($base)+ $($paths)*];

            const _: () = {
                #[allow(unused_imports, reason = "the composition uses some of the declarations")]
                use $crate::driver_declarations::*;
                use $crate::driver_declarations::nitori_driver as __hatate_nitori_driver;
                $($decls)*

                // Keep T generic so a part can refer to T::Choices. The
                // equality fixes T to the local host, its own driver composition.
                $crate::driver_declarations::nitori_driver::__composition_with_driver! {
                    [__hatate_nitori_driver]
                    impl<T> for __HatateHost: Connection<T>, StoppedClock, WakePriority
                    where
                        __HatateHost: ConnectionComposition<Driver = T>,
                        T: ConnectionComposition<
                            Choices = __HatateChoices,
                            Protocol = __HatateProtocol,
                        >;
                    parts [Core<T>, Qpack<T> $($drivers)*];
                    views {
                        pub ConnectionView for Connection<T>;
                        pub PeerStreamView for PeerUnidirectional<T> under Connection<T> key StreamId;
                        pub RequestStreamView for RequestStream<T> under Connection<T> key StreamId;
                    }
                    handlers [
                        Connection<T>: ConnectionHandler<T>,
                        PeerUnidirectional<T>: PeerHandler<T>,
                        RequestStream<T>: RequestHandler<T>
                    ];
                    locators {}
                    scoped {}
                }

                impl $crate::ConnectionComposition for __HatateHost {
                    type Choices = __HatateChoices;
                    type Protocol = __HatateProtocol;
                    type Driver = Self;
                }

                impl DriverComposition<__HatateHost> for __HatateHost {
                    fn driver_args(args: PartDriverArgs<Self>) -> ArgsOf<PartsOf<Self>> {
                        // HTTP/3 brings no arguments for its driver parts.
                        let HeadTail { head: (), tail: rest } = NonEmpty::pop_head(args);
                        $crate::__composition! { @args rest [(), ()] [$($plan)*] }
                    }
                }
            };
        };
    };

    // The arguments of the driver parts: those of the extensions that bring
    // one, after HTTP/3's two; an extension without one takes `()`.
    (@args $rest:ident [$($args:expr),*] []) => {{
        let _: List0 = $rest;
        $crate::driver_declarations::list![$($args),*]
    }};
    (@args $rest:ident [$($args:expr),*] [drop $($plan:tt)*]) => {{
        let HeadTail { head: (), tail: $rest } = NonEmpty::pop_head($rest);
        $crate::__composition! { @args $rest [$($args),*] [$($plan)*] }
    }};
    (@args $rest:ident [$($args:expr),*] [keep $($plan:tt)*]) => {{
        let HeadTail { head: driver_args, tail: $rest } = NonEmpty::pop_head($rest);
        $crate::__composition! { @args $rest [$($args,)* driver_args] [$($plan)*] }
    }};
}

/// What [`composition!`] writes for [`Http`](crate::Http): HTTP/3 itself,
/// whose driver parts every composition has. The hidden macro of `Http`.
#[doc(hidden)]
#[macro_export]
macro_rules! __http_part_entry {
    ([$($next:tt)+] [$($state:tt)*]) => {
        $($next)+! { $($state)* [base] }
    };
}
