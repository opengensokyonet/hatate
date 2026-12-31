//! A protocol part that brings a driver part to the connection, written
//! outside the crate as an extension writes one: its entry macro is exported
//! and finds its declarations through `$crate`, the host lists it by path,
//! and `composition!` puts the driver part after those of HTTP/3, builds it
//! from the part's share of the parameters the host gives, and runs its
//! call when the connection starts. The call borrows the layer, the role and
//! the settings of the peer from the core, and a handle reaches the
//! component of the driver part through the connection.
#![feature(impl_trait_in_assoc_type)]

mod empty_part;

use std::{
    cell::RefCell,
    future::Future,
    pin::Pin,
    rc::Rc,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

use hatate_connection::{
    ConnectionConfig, ConnectionCore, ConnectionHandle, ConnectionLoan, Http, LayerChoices,
    driver_declarations::{PeerSide, Quic},
    error::{ConnectionEnd, ConnectionError},
    test_support::{MemoryLayer, memory_layers},
};
use hatate_wire::Role;
use nitori_driver::{
    need::{Mut, Ref},
    nitori_hetero::list::list,
};

/// The extension: everything in it uses only the paths an extension in
/// another package has.
mod probe {
    use std::{
        future::poll_fn,
        marker::PhantomData,
        task::{Poll, Waker},
    };

    use hatate_connection::{
        ConnectionChoices, ConnectionComposition, LayerOf,
        driver_declarations::{Closing, Connection, ConnectionStart, PeerSide, Quic},
        error::ConnectionError,
        protocol::{DivideLocal, DividedLocal, PartStart},
    };
    use hatate_wire::{
        Role,
        settings::{MaxFieldSectionSize, set::SettingList},
    };
    use nitori_call::{LentAccess, call};
    use nitori_driver::nitori_hetero::list::List0;
    use nitori_driver::{
        call::{CallFamily, CallKind, Composition, Declared, LoanNeeds as _},
        component::{ArgsOf, Build, Component, Part, PartList},
        export_needs,
        id::Numbered,
        need::{Mut, Pos, Ref, View},
        nitori_hetero::{List, list_pat},
        part,
    };

    /// A protocol part that adds nothing to HTTP/3 but a driver part.
    #[derive(Numbered)]
    pub struct Probe;

    crate::empty_part::no_streams!(Probe);

    impl<C: ConnectionChoices> hatate_connection::protocol::Part<C, hatate_connection::Http> for Probe {
        type Output = hatate_connection::Http;
    }

    impl<T: ConnectionComposition> hatate_connection::protocol::TrackRequestStreams<T> for Probe {}

    impl<T: ConnectionComposition> hatate_connection::protocol::PartKeeps<T> for Probe {}

    impl<T: ConnectionComposition> hatate_connection::protocol::stream_ends::PartStreamEnds<T>
        for Probe
    {
    }

    /// What the host gives the probe: a value for its driver part, and
    /// nothing for its settings.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ProbeLocal {
        pub value: u32,
        /// Whether the call fails the connection once the peer's settings
        /// arrive.
        pub fail_on_settings: bool,
    }

    impl DivideLocal<(), ProbeArgs> for ProbeLocal {
        fn divide_local(self) -> DividedLocal<(), ProbeArgs> {
            DividedLocal {
                settings: (),
                driver_args: ProbeArgs {
                    value: self.value,
                    fail_on_settings: self.fail_on_settings,
                },
            }
        }
    }

    /// The arguments of the driver part.
    #[derive(Clone, Copy, Debug)]
    pub struct ProbeArgs {
        value: u32,
        fail_on_settings: bool,
    }

    impl PartStart for Probe {
        type Wire = crate::empty_part::Wire;
        type Local = ProbeLocal;
        type SettingsLocal = ();
        type DriverArgs = ProbeArgs;
        fn local_slots((): (), _role: Role) -> <List0 as SettingList>::Slots {
            <List0 as SettingList>::empty()
        }
    }

    #[derive(Numbered)]
    pub struct ProbeTag;

    /// The driver part of the probe: a component built from its arguments,
    /// and a call that watches the core when the connection starts.
    pub struct ProbeDriverPart<T>(PhantomData<fn() -> T>);

    impl<T> Numbered for ProbeDriverPart<T> {
        type Number = <ProbeTag as Numbered>::Number;
    }

    /// The component of the probe on the connection node.
    #[derive(Debug, Numbered)]
    pub struct ProbeState {
        /// The arguments of the driver part.
        pub value: u32,
        pub fail_on_settings: bool,
        /// Whether the call of the driver part ran.
        pub started: bool,
        /// The role the call read from the core.
        pub role: Option<Role>,
        /// Whether the call cloned the layer it borrowed.
        pub layer_cloned: bool,
        /// SETTINGS_MAX_FIELD_SECTION_SIZE of the peer, as the call read it
        /// once the settings of the peer arrived.
        pub peer_max_field_section_size: Option<u64>,
        /// The call, waiting for the settings of the peer.
        pub waker: Option<Waker>,
    }

    part! {
        pub impl<T: ConnectionComposition, L> Part<L> for ProbeDriverPart<T> {
            type Args = ProbeArgs;
            components [Connection<T>: [ProbeState]];
            calls [Connection<T>: [Watch<T>]];
        }
    }

    #[export_needs(export)]
    impl<T: ConnectionComposition, L: PartList<L>> Build<ProbeDriverPart<T>, L, Connection<T>>
        for ProbeState
    {
        fn build<P: Pos>(
            _: &mut ConnectionStart<T>,
            own: &ProbeArgs,
            _: &ArgsOf<L>,
            _: View<'_, Self::BuildNeeds, P>,
        ) -> Self {
            Self {
                value: own.value,
                fail_on_settings: own.fail_on_settings,
                started: false,
                role: None,
                layer_cloned: false,
                peer_max_field_section_size: None,
                waker: None,
            }
        }
    }

    #[export_needs(export)]
    impl<T: ConnectionComposition, L: PartList<L>> Component<ProbeDriverPart<T>, L, Connection<T>>
        for ProbeState
    {
    }

    /// Reads the role and the layer from the core when the connection
    /// starts, and the settings of the peer once they arrive; fails the
    /// connection if the host asked for that.
    #[call]
    pub async fn watch<T: ConnectionComposition, W: CallFamily<C = Watch<T>, K = Connection<T>>>(
        host: &mut impl LentAccess<Family = W>,
    ) {
        host.with(|mut view| {
            let list_pat![state, quic, _, _] = view.needs();
            state.started = true;
            state.role = Some(quic.role());
            let _layer: LayerOf<T::Choices> = quic.layer_mut().clone();
            state.layer_cloned = true;
        });
        poll_fn(|cx| {
            host.with(|mut view| {
                let list_pat![state, _, peer, closing] = view.needs();
                let Some(settings) = peer.settings() else {
                    state.waker = Some(cx.waker().clone());
                    return Poll::Pending;
                };
                state.peer_max_field_section_size = settings
                    .find::<MaxFieldSectionSize>()
                    .map(|setting| setting.value().get().get());
                if state.fail_on_settings {
                    closing.fail(ConnectionError::PushNotAllowed);
                }
                Poll::Ready(())
            })
        })
        .await;
    }

    #[export_needs(export)]
    impl<T: ConnectionComposition, Q: Composition> CallKind<Q, Connection<T>> for Watch<T> {
        type Needs = List![
            Mut<ProbeState>,
            Mut<Quic<LayerOf<T::Choices>>>,
            Ref<PeerSide<T>>,
            Mut<Closing>
        ];
        type Plan = Declared<Self>;
        type Op = Self;
        fn start(_: &mut ConnectionStart<T>) -> Self {
            Watch::new()
        }
    }

    /// What `composition!` finds of the extension, as an extension re-exports
    /// its declarations for hosts in other packages.
    pub mod declarations {
        #[nitori_driver::reexport_declarations(part)]
        pub use super::ProbeDriverPart;
        #[nitori_driver::reexport_declarations(Build, Component)]
        pub use super::ProbeState;
        #[nitori_driver::reexport_declarations(CallKind)]
        pub use super::Watch;
    }

    /// What the host's `composition!` asks of the part: its driver part, and
    /// the declarations the composition needs in scope for it.
    #[doc(hidden)]
    #[macro_export]
    macro_rules! __probe_part_entry {
        ([$($next:tt)+] [$($state:tt)*]) => {
            $($next)+! {
                $($state)*
                [ext { use $crate::probe::declarations::*; } [ProbeDriverPart<T>]]
            }
        };
    }
    pub use crate::__probe_part_entry as Probe;
}

/// HTTP/3 with the probe.
struct Probed;
hatate_connection::composition!(impl for Probed: LayerChoices<MemoryLayer>, [Http, probe::Probe]);

use probe::{ProbeLocal, ProbeState};

type Shared = Rc<RefCell<ConnectionCore<Probed>>>;

/// What the handle reads of the probe's component.
fn probe(handle: &ConnectionHandle<Shared>) -> Option<(u32, bool)> {
    handle.lend_connection::<Ref<ProbeState>, (), _>(|loan| match loan {
        ConnectionLoan::Live(state) => Some((state.value, state.started)),
        ConnectionLoan::Ended(_) => None,
    })
}

fn poll_driver(
    driver: &mut hatate_connection::test_support::LocalDriver<Probed>,
) -> Poll<ConnectionEnd> {
    Pin::new(driver).poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn a_driver_part_is_built_from_its_arguments_and_its_call_runs() {
    let (_, server) = memory_layers();
    let shared: Shared = Rc::new(RefCell::new(
        ConnectionCore::with_settings(
            server,
            Role::Server,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                ProbeLocal {
                    value: 7,
                    fail_on_settings: false
                }
            ]),
        )
        .unwrap(),
    ));
    let mut driver = hatate_connection::ConnectionDriver::new(shared.clone()).unwrap();
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    // Built when the connection is made, before it is polled.
    assert_eq!(probe(&handle), Some((7, false)));

    assert!(poll_driver(&mut driver).is_pending());
    assert_eq!(probe(&handle), Some((7, true)));
}

#[test]
fn with_config_gives_the_driver_part_the_default_arguments() {
    let (_, server) = memory_layers();
    let mut driver = ConnectionCore::<Probed>::new(server, Role::Server);
    assert_eq!(
        driver.lend::<Ref<ProbeState>, _>(|state| state.value),
        Some(0)
    );
}

#[test]
fn the_driver_of_a_composition_with_a_driver_part_is_send() {
    fn assert_send<T: Send>(_: &T) {}
    let (_, server) = memory_layers();
    let driver = Arc::new(Mutex::new(ConnectionCore::<Probed>::new(
        server,
        Role::Server,
    )));
    assert_send(&driver);
}

/// A server of the probe and a plain HTTP/3 client, polled until the
/// settings of the client reached the server's core and the call, woken if it
/// waited, has had its turn; and how the server's connection ended, if it
/// did.
fn run_with_settings(
    local: ProbeLocal,
) -> (
    Rc<hatate_connection::test_support::Driven<Probed>>,
    Option<ConnectionEnd>,
) {
    let (client_layer, server_layer) = memory_layers();
    let client = ConnectionCore::<LayerChoices<MemoryLayer>>::new(client_layer, Role::Client);
    let server = ConnectionCore::<Probed>::with_settings(
        server_layer,
        Role::Server,
        ConnectionConfig::default(),
        hatate_connection::protocol::PartLocals(list![(), local]),
    )
    .unwrap();
    let server = Rc::new(hatate_connection::test_support::Driven::new(server));
    let mut client =
        hatate_connection::ConnectionDriver::new(nitori_sync::Exclusive::new(client)).unwrap();
    let (mut end, mut client_end) = (None, None);
    for round in 0..12 {
        if round == 10 && end.is_none() {
            // The probe has no event of its own to wake a call that waits.
            let waker = server
                .borrow_mut()
                .direct(|op| {
                    op.lend_checked::<Mut<ProbeState>, _>(
                        nitori_driver::driver::AuthorizedProof::new(()),
                        |state| state.waker.take(),
                    )
                })
                .expect("the driver can be entered");
            if let Some(waker) = waker {
                waker.wake();
            }
        }
        if end.is_none()
            && let Poll::Ready(ended) = poll_driver(&mut server.driver())
        {
            end = Some(ended);
        }
        // The client ends once the server closes the layer.
        if client_end.is_none()
            && let Poll::Ready(ended) =
                Pin::new(&mut client).poll(&mut Context::from_waker(Waker::noop()))
        {
            client_end = Some(ended);
        }
    }
    assert_eq!(client_end.is_some(), end.is_some());
    (server, end)
}

#[test]
fn the_call_borrows_the_layer_the_role_and_the_settings_of_the_peer() {
    let (server, end) = run_with_settings(ProbeLocal::default());
    assert_eq!(end, None);
    // The core's components, as an extension's own handle reads them.
    assert_eq!(
        server
            .borrow_mut()
            .lend::<Ref<Quic<MemoryLayer>>, _>(|quic| quic.role()),
        Some(Role::Server)
    );
    assert_eq!(
        server
            .borrow_mut()
            .lend::<Ref<PeerSide<Probed>>, _>(|peer| peer.settings().is_some()),
        Some(true)
    );
    // The call read the layer and the role when it started, and the settings
    // of the client (SETTINGS_MAX_FIELD_SECTION_SIZE 16384) once they arrived.
    let read = server
        .borrow_mut()
        .lend::<Ref<ProbeState>, _>(|state| {
            (
                state.role,
                state.layer_cloned,
                state.peer_max_field_section_size,
            )
        })
        .expect("the driver can be entered");
    assert_eq!(read, (Some(Role::Server), true, Some(16384)));
}

#[test]
fn the_call_fails_the_connection_through_the_core() {
    let (_, end) = run_with_settings(ProbeLocal {
        value: 0,
        fail_on_settings: true,
    });
    let Some(ConnectionEnd::Failed { error }) = end else {
        panic!("the connection did not fail: {end:?}");
    };
    assert_eq!(error, ConnectionError::PushNotAllowed);
}
impl nitori_driver::driver::ExternalAuthority for ProbeState {
    type Authority = ();
}
