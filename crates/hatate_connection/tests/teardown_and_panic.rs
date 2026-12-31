//! Tests for true tree teardown, outside retention (`PeerSummary` and
//! `PartKeeps`/`RemainsOfPart`), `UnwindNotice` wakeup, and elimination of
//! cascading panics after driver/handle panics.
#![feature(impl_trait_in_assoc_type)]

mod empty_part;

use nitori_codec::EncodeInto as _;
use std::{
    future::Future,
    marker::PhantomData,
    pin::{Pin, pin},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use hatate_connection::{
    AcceptRequestError, CloseError, ConnectionChoices, ConnectionComposition, ConnectionConfig,
    ConnectionCore, ConnectionEnded, ConnectionHandle, ConnectionLoan, Headers, HeadersFrame, Http,
    LayerChoices, OpenRequestError, PseudoHeaders, ReadRequestStreamError, RemainsOfPart,
    RequestPseudoHeaders, WriteRequestStreamError,
    driver_declarations::{Connection, ConnectionStart, PeerSide},
    error::{ConnectionEnd, ConnectionEndedError, SendGoawayError},
    protocol::{
        DivideLocal, DividedLocal, Part, PartKeeps, PartStart, TrackRequestStreams,
        stream_ends::PartStreamEnds,
    },
    quic::{BidirectionalStream, QuicLayer as _},
    test_support::{MemoryLayer, closed_by_peer, closed_here, memory_layers},
};
use hatate_wire::settings::set::SettingList;
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    method::Method,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_driver::nitori_hetero::list::List0;
use nitori_driver::{
    capability::Capability,
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    driver::{AuthorizedCapability, ExternalAuthority},
    export_needs,
    id::Numbered,
    need::{Cap, Mut, Pos, Ref, View},
    nitori_hetero::{List, list::list},
    part,
};
use sakuya_var_int::VarInt;

mod tracker {
    use super::*;

    /// Protocol part tracking tree drops and extracting an outside summary.
    #[derive(Numbered)]
    pub struct TrackPart;

    crate::empty_part::no_streams!(TrackPart);

    #[derive(Clone, Default)]
    pub struct TrackLocal {
        pub drop_count: Arc<AtomicUsize>,
    }

    impl DivideLocal<(), Arc<AtomicUsize>> for TrackLocal {
        fn divide_local(self) -> DividedLocal<(), Arc<AtomicUsize>> {
            DividedLocal {
                settings: (),
                driver_args: self.drop_count,
            }
        }
    }

    impl<C: ConnectionChoices> Part<C, Http> for TrackPart {
        type Output = Http;
    }

    impl<T: ConnectionComposition> TrackRequestStreams<T> for TrackPart {}
    impl<T: ConnectionComposition> PartStreamEnds<T> for TrackPart {}

    impl PartStart for TrackPart {
        type Wire = crate::empty_part::Wire;
        type Local = TrackLocal;
        type SettingsLocal = ();
        type DriverArgs = Arc<AtomicUsize>;

        fn local_slots((): (), _role: Role) -> <List0 as SettingList>::Slots {
            <List0 as SettingList>::empty()
        }
    }

    #[derive(Clone, Copy)]
    pub struct TrackAuthority(());

    impl TrackAuthority {
        pub const fn grant() -> Self {
            Self(())
        }
    }

    #[derive(Numbered)]
    pub struct TrackState {
        pub value: u32,
        drop_count: Arc<AtomicUsize>,
    }

    impl Drop for TrackState {
        fn drop(&mut self) {
            self.drop_count.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl ExternalAuthority for TrackState {
        type Authority = TrackAuthority;
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct TrackRemains {
        pub final_value: u32,
        pub extracted: bool,
    }

    impl ExternalAuthority for TrackRemains {
        type Authority = TrackAuthority;
    }

    impl RemainsOfPart for TrackRemains {
        type Part = TrackPart;
    }

    #[derive(Numbered)]
    pub struct TrackDriverPartTag;

    pub struct TrackDriverPart<T>(PhantomData<fn() -> T>);

    impl<T> Numbered for TrackDriverPart<T> {
        type Number = <TrackDriverPartTag as Numbered>::Number;
    }

    part! {
        pub impl<T: ConnectionComposition, L> DriverPart<L> for TrackDriverPart<T> {
            type Args = Arc<AtomicUsize>;
            components [Connection<T>: [TrackState]];
        }
    }

    #[export_needs(export)]
    impl<T: ConnectionComposition, L: PartList<L>> Build<TrackDriverPart<T>, L, Connection<T>>
        for TrackState
    {
        fn build<P: Pos>(
            _: &mut ConnectionStart<T>,
            own: &Arc<AtomicUsize>,
            _: &ArgsOf<L>,
            _: View<'_, Self::BuildNeeds, P>,
        ) -> Self {
            Self {
                value: 42,
                drop_count: Arc::clone(own),
            }
        }
    }

    #[export_needs(export)]
    impl<T: ConnectionComposition, L: PartList<L>> Component<TrackDriverPart<T>, L, Connection<T>>
        for TrackState
    {
    }

    hatate_connection::__composition! {
        @capability
        trait LendsTrackState: ConnectionComposition<
            Driver: nitori_driver::driver::Lend<
                nitori_driver::call::RootOf<Self::Driver>,
                Ref<TrackState>,
            >,
        >
    }

    impl<T: LendsTrackState> PartKeeps<T> for TrackPart {
        type Kept = TrackRemains;

        fn take_kept(driver: &mut hatate_connection::ConnectionOp<'_, T>) -> Self::Kept {
            driver
                .lend::<Ref<TrackState>, _>(|state| TrackRemains {
                    final_value: state.value,
                    extracted: true,
                })
                .unwrap_or_default()
        }
    }

    pub mod declarations {
        #[nitori_driver::reexport_declarations(part)]
        pub use super::TrackDriverPart;
        #[nitori_driver::reexport_declarations(Build, Component)]
        pub use super::TrackState;
    }

    #[doc(hidden)]
    #[macro_export]
    macro_rules! __track_part_entry {
        ([$($next:tt)+] [$($state:tt)*]) => {
            $($next)+! {
                $($state)*
                [ext { use $crate::tracker::declarations::*; } [TrackDriverPart<T>]]
            }
        };
    }
    pub use crate::__track_part_entry as TrackPart;
}

struct Tracked;
hatate_connection::composition!(
    impl for Tracked: LayerChoices<MemoryLayer>, [Http, tracker::TrackPart]
);

type Shared = Rc<hatate_connection::test_support::Driven<Tracked>>;

struct CountingWaker(AtomicUsize);

impl CountingWaker {
    fn woken(&self) -> usize {
        self.0.load(Ordering::SeqCst)
    }
}

impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

fn counting_waker() -> (Arc<CountingWaker>, Waker) {
    let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
    (counter.clone(), Waker::from(counter))
}

struct PanickingProofCap;

#[nitori_driver::export_needs]
impl Capability for PanickingProofCap {
    type Needs = List![];
    type Object<'t, P: Pos> = ();

    fn assemble<'t, P: Pos>(_: View<'t, Self::Needs, P>) -> Self::Object<'t, P> {}
}

impl AuthorizedCapability for PanickingProofCap {
    fn proof(
        _: nitori_driver::driver::AuthorizeToken<Self>,
    ) -> <Self::Needs as nitori_driver::driver::AuthorizedNeed>::Proof {
        panic!("proof panicked before entering driver");
    }
}

fn tracked_pair(
    client_drops: Arc<AtomicUsize>,
    server_drops: Arc<AtomicUsize>,
) -> (
    Shared,
    ConnectionHandle<Shared>,
    MemoryLayer,
    Shared,
    ConnectionHandle<Shared>,
    MemoryLayer,
) {
    let (client_layer, server_layer) = memory_layers();
    let client_shared = Rc::new(hatate_connection::test_support::Driven::new(
        ConnectionCore::<Tracked>::with_settings(
            client_layer.clone(),
            Role::Client,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                tracker::TrackLocal {
                    drop_count: client_drops
                }
            ]),
        )
        .unwrap(),
    ));
    let server_shared = Rc::new(hatate_connection::test_support::Driven::new(
        ConnectionCore::<Tracked>::with_settings(
            server_layer.clone(),
            Role::Server,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                tracker::TrackLocal {
                    drop_count: server_drops
                }
            ]),
        )
        .unwrap(),
    ));
    (
        client_shared.clone(),
        ConnectionHandle::new(client_shared).unwrap(),
        client_layer,
        server_shared.clone(),
        ConnectionHandle::new(server_shared).unwrap(),
        server_layer,
    )
}

fn settle_drivers(
    client: &Shared,
    server: &Shared,
) -> (Option<ConnectionEnd>, Option<ConnectionEnd>) {
    let (mut c_end, mut s_end) = (None, None);
    for _ in 0..30 {
        if c_end.is_none()
            && let Poll::Ready(end) =
                Pin::new(&mut *client.driver()).poll(&mut Context::from_waker(Waker::noop()))
        {
            c_end = Some(end);
        }
        if s_end.is_none()
            && let Poll::Ready(end) =
                Pin::new(&mut *server.driver()).poll(&mut Context::from_waker(Waker::noop()))
        {
            s_end = Some(end);
        }
    }
    (c_end, s_end)
}

fn marked<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

fn get_request() -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(RequestPseudoHeaders::Standard {
            method: marked(Method::GET),
            scheme: marked(Scheme::HTTPS),
            authority: Some(marked(Authority::new(b"example.com").unwrap())),
            path: marked(PathAndQuery::from_static("/").unwrap()),
        }),
        fields: FieldSection::new(),
    }
}

#[test]
fn clean_end_drops_tree_immediately_and_retains_peer_summary_and_part_remains() {
    let client_drops = Arc::new(AtomicUsize::new(0));
    let server_drops = Arc::new(AtomicUsize::new(0));
    let (client_shared, client, _, server_shared, server, _) =
        tracked_pair(client_drops.clone(), server_drops.clone());

    settle_drivers(&client_shared, &server_shared);
    assert_eq!(client_drops.load(Ordering::SeqCst), 0);
    assert_eq!(server_drops.load(Ordering::SeqCst), 0);
    assert!(client.peer_settings_received());
    assert!(server.peer_settings_received());

    // Mutate TrackState before closing so we verify extracted remains reflect live value.
    client.lend_connection_with::<Mut<tracker::TrackState>, tracker::TrackRemains, _>(
        tracker::TrackAuthority::grant(),
        tracker::TrackAuthority::grant(),
        |loan| match loan {
            ConnectionLoan::Live(state) => state.value = 99,
            ConnectionLoan::Ended(_) => panic!("expected live connection"),
        },
    );
    server
        .send_goaway(GoawayId::new(VarInt::from_u32(4)))
        .unwrap();
    settle_drivers(&client_shared, &server_shared);
    assert_eq!(
        client.peer_goaway(),
        Some(GoawayId::new(VarInt::from_u32(4)))
    );

    client.close(ErrorCode::H3_NO_ERROR).unwrap();
    let (c_end, s_end) = settle_drivers(&client_shared, &server_shared);
    assert_eq!(
        c_end,
        Some(ConnectionEnd::Closed {
            code: ErrorCode::H3_NO_ERROR
        })
    );
    assert!(matches!(s_end, Some(ConnectionEnd::LayerEnded { .. })));

    // Both trees were dropped as soon as the drivers completed!
    assert_eq!(client_drops.load(Ordering::SeqCst), 1);
    assert_eq!(server_drops.load(Ordering::SeqCst), 1);
    assert!(
        client_shared
            .borrow_mut()
            .lend::<Ref<PeerSide<Tracked>>, _>(|_| ())
            .is_none()
    );

    // Peer summaries and part remains are readable outside the tree.
    assert_eq!(
        client.end(),
        Some(ConnectionEnd::Closed {
            code: ErrorCode::H3_NO_ERROR
        })
    );
    assert!(client.peer_settings_received());
    assert_eq!(
        client.peer_goaway(),
        Some(GoawayId::new(VarInt::from_u32(4)))
    );
    assert!(client.peer_max_field_section_size().is_some());
    assert!(client.with_peer_settings(|_| ()).is_some());

    client.lend_connection::<Ref<tracker::TrackState>, tracker::TrackRemains, _>(
        |loan| match loan {
            ConnectionLoan::Live(_) => panic!("tree must be dropped"),
            ConnectionLoan::Ended(ConnectionEnded { end, kept }) => {
                assert_eq!(
                    end,
                    ConnectionEnd::Closed {
                        code: ErrorCode::H3_NO_ERROR
                    }
                );
                assert_eq!(
                    kept,
                    &tracker::TrackRemains {
                        final_value: 99,
                        extracted: true
                    }
                );
            }
        },
    );
}

#[test]
fn dropping_shared_driver_tears_down_tree_and_keeps_summary() {
    let client_drops = Arc::new(AtomicUsize::new(0));
    let server_drops = Arc::new(AtomicUsize::new(0));
    let (client_shared, client, _, server_shared, server, _) =
        tracked_pair(client_drops.clone(), server_drops.clone());

    settle_drivers(&client_shared, &server_shared);
    let mut waiting_accept = pin!(server.accept_request());
    let (woken, waker) = counting_waker();
    assert!(
        waiting_accept
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );

    let driver = server_shared.take_driver();
    assert_eq!(server_drops.load(Ordering::SeqCst), 0);
    drop(driver);

    assert_eq!(server_drops.load(Ordering::SeqCst), 1);
    assert_eq!(server.end(), Some(ConnectionEnd::DriverDropped));
    assert!(server.peer_settings_received());
    assert_eq!(woken.woken(), 1);
    assert_eq!(
        waiting_accept
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .map(|res| res.map(|_| ())),
        Poll::Ready(Err(AcceptRequestError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::DriverDropped
            }
        }))
    );

    server.lend_connection::<Ref<tracker::TrackState>, tracker::TrackRemains, _>(
        |loan| match loan {
            ConnectionLoan::Live(_) => panic!("tree must be dropped"),
            ConnectionLoan::Ended(ended) => {
                assert_eq!(ended.end, ConnectionEnd::DriverDropped);
                assert!(ended.kept.extracted);
                assert_eq!(ended.kept.final_value, 42);
            }
        },
    );
    let _ = client;
}

#[test]
fn failed_and_layer_ended_connections_drop_tree_immediately() {
    let client_drops = Arc::new(AtomicUsize::new(0));
    let server_drops = Arc::new(AtomicUsize::new(0));
    let (client_shared, _client, client_layer, server_shared, server, _) =
        tracked_pair(client_drops.clone(), server_drops.clone());

    settle_drivers(&client_shared, &server_shared);
    client_layer.close(ErrorCode::H3_GENERAL_PROTOCOL_ERROR);
    let (c_end, s_end) = settle_drivers(&client_shared, &server_shared);
    assert_eq!(
        c_end,
        Some(ConnectionEnd::LayerEnded {
            end: closed_here(ErrorCode::H3_GENERAL_PROTOCOL_ERROR),
        })
    );
    assert_eq!(
        s_end,
        Some(ConnectionEnd::LayerEnded {
            end: closed_by_peer(ErrorCode::H3_GENERAL_PROTOCOL_ERROR),
        })
    );
    assert_eq!(client_drops.load(Ordering::SeqCst), 1);
    assert_eq!(server_drops.load(Ordering::SeqCst), 1);
    assert!(server.peer_settings_received());
}

#[test]
fn panic_in_lend_wakes_driver_drops_tree_wakes_waiters_and_never_cascades() {
    let client_drops = Arc::new(AtomicUsize::new(0));
    let server_drops = Arc::new(AtomicUsize::new(0));
    let (_client_shared, client, client_layer, server_shared, server, _) =
        tracked_pair(client_drops.clone(), server_drops.clone());

    // Settle client & server partially before server settings arrive on client?
    // First test waking a peer_settings() waiter on a fresh unpolled peer, plus
    // accept_request() waiter and QPACK blocked stream waiter on server.
    let mut server_driver = server_shared.take_driver();
    let (drv_woken, drv_waker) = counting_waker();
    assert!(
        Pin::new(&mut server_driver)
            .poll(&mut Context::from_waker(&drv_waker))
            .is_pending()
    );

    // Waiters: accept_request, peer_settings (before settings arrive), and QPACK blocked stream.
    let (accept_woken, accept_waker) = counting_waker();
    let mut accept_fut = pin!(server.accept_request());
    assert!(
        accept_fut
            .as_mut()
            .poll(&mut Context::from_waker(&accept_waker))
            .is_pending()
    );

    let (settings_woken, settings_waker) = counting_waker();
    let mut settings_fut = pin!(server.peer_settings(|_| ()));
    assert!(
        settings_fut
            .as_mut()
            .poll(&mut Context::from_waker(&settings_waker))
            .is_pending()
    );

    // Open a request stream from client with a HEADERS frame referencing dynamic table entry (RIC=1).
    let raw = client_layer.open_bidirectional();
    // HEADERS frame (type 0x01, len 0x04): prefix RIC=1 (0x02, 0x00), static/indexed field (0x80).
    raw.send.write(&[0x01, 0x03, 0x02, 0x00, 0x80]);

    // Poll server driver until the request is queued in Incoming.
    for _ in 0..10 {
        let _ = Pin::new(&mut server_driver).poll(&mut Context::from_waker(&drv_waker));
    }
    assert!(accept_woken.woken() >= 1);
    let Poll::Ready(Ok(BidirectionalStream {
        receive: mut req_reader,
        send: req_writer,
    })) = accept_fut
        .as_mut()
        .poll(&mut Context::from_waker(&accept_waker))
    else {
        panic!("expected request to be accepted");
    };
    let (qpack_woken, qpack_waker) = counting_waker();
    let mut read_fut = Box::pin(
        req_reader
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>(),
    );
    assert!(
        read_fut
            .as_mut()
            .poll(&mut Context::from_waker(&qpack_waker))
            .is_pending()
    );

    // Register another accept_request waiter on server.
    let (accept2_woken, accept2_waker) = counting_waker();
    let mut accept2_fut = pin!(server.accept_request());
    assert!(
        accept2_fut
            .as_mut()
            .poll(&mut Context::from_waker(&accept2_waker))
            .is_pending()
    );

    // Poll server driver once more so outer waker is `drv_waker`, and remember wake count.
    assert!(
        Pin::new(&mut server_driver)
            .poll(&mut Context::from_waker(&drv_waker))
            .is_pending()
    );
    let wakes_before = drv_woken.woken();

    // Panic inside a handle lend_connection closure!
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        server.lend_connection::<Ref<tracker::TrackState>, (), _>(|_| {
            panic!("boom inside lend_connection");
        });
    }));
    assert!(panicked.is_err());

    // The failing entry retires the tree and wakes every waiter before
    // the driver is polled or a handle probes the connection.
    assert!(drv_woken.woken() > wakes_before);
    assert_eq!(server_drops.load(Ordering::SeqCst), 1);
    assert!(settings_woken.woken() >= 1);
    assert!(qpack_woken.woken() >= 1);
    assert!(accept2_woken.woken() >= 1);

    // The driver observes the published end without dropping the tree twice.
    assert_eq!(
        Pin::new(&mut server_driver).poll(&mut Context::from_waker(&drv_waker)),
        Poll::Ready(ConnectionEnd::Panicked)
    );
    assert_eq!(server_drops.load(Ordering::SeqCst), 1);

    // Every existing waiter resolves cleanly with ConnectionEnd::Panicked!
    assert_eq!(
        settings_fut
            .as_mut()
            .poll(&mut Context::from_waker(&settings_waker)),
        Poll::Ready(Err(ConnectionEndedError {
            end: ConnectionEnd::Panicked
        }))
    );
    assert_eq!(
        accept2_fut
            .as_mut()
            .poll(&mut Context::from_waker(&accept2_waker))
            .map(|r| r.map(|_| ())),
        Poll::Ready(Err(AcceptRequestError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        }))
    );
    assert!(matches!(
        read_fut
            .as_mut()
            .poll(&mut Context::from_waker(&qpack_waker)),
        Poll::Ready(Err(ReadRequestStreamError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        }))
    ));
    drop(read_fut);
    drop(req_reader);
    drop(req_writer);

    // Every subsequent handle operation returns structured Panicked outcomes and NEVER panics!
    assert_eq!(server.end(), Some(ConnectionEnd::Panicked));
    assert_eq!(
        server.close(ErrorCode::H3_NO_ERROR),
        Err(CloseError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        })
    );
    assert_eq!(
        server.send_goaway(GoawayId::new(VarInt::from_u32(0))),
        Err(SendGoawayError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        })
    );
    assert!(!server.peer_settings_received());
    assert_eq!(server.peer_goaway(), None);
    assert_eq!(server.peer_max_push_id(), None);
    assert_eq!(server.peer_max_field_section_size(), None);
    assert_eq!(server.peer_qpack_max_table_capacity(), None);
    assert_eq!(server.peer_qpack_blocked_streams(), None);
    assert!(server.with_peer_settings(|_| ()).is_none());

    server.lend_connection::<Ref<tracker::TrackState>, tracker::TrackRemains, _>(
        |loan| match loan {
            ConnectionLoan::Live(_) => panic!("tree must not be live"),
            ConnectionLoan::Ended(ended) => {
                assert_eq!(ended.end, ConnectionEnd::Panicked);
                assert!(!ended.kept.extracted);
            }
        },
    );
    server.lend_connection_with::<Mut<tracker::TrackState>, tracker::TrackRemains, _>(
        tracker::TrackAuthority::grant(),
        tracker::TrackAuthority::grant(),
        |loan| match loan {
            ConnectionLoan::Live(_) => panic!("tree must not be live"),
            ConnectionLoan::Ended(ended) => {
                assert_eq!(ended.end, ConnectionEnd::Panicked);
                ended.kept.final_value = 7;
            }
        },
    );

    // Dropping the completed ConnectionDriver does not double-drop or overwrite Panicked.
    drop(server_driver);
    assert_eq!(server.end(), Some(ConnectionEnd::Panicked));
    assert_eq!(server_drops.load(Ordering::SeqCst), 1);
    let _ = client;
}

#[test]
fn handle_probe_before_driver_poll_tears_down_after_panic_and_driver_still_completes() {
    let client_drops = Arc::new(AtomicUsize::new(0));
    let server_drops = Arc::new(AtomicUsize::new(0));
    let (client_shared, client, _, server_shared, _server, _) =
        tracked_pair(client_drops.clone(), server_drops.clone());

    let mut client_driver = client_shared.take_driver();
    assert!(
        Pin::new(&mut client_driver)
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.lend_connection::<Ref<tracker::TrackState>, (), _>(|_| {
            panic!("boom before driver poll");
        });
    }));
    assert!(panicked.is_err());
    assert_eq!(client_drops.load(Ordering::SeqCst), 1);

    // The probe observes the end already published by the failed operation.
    assert_eq!(client.end(), Some(ConnectionEnd::Panicked));
    assert_eq!(client_drops.load(Ordering::SeqCst), 1);

    // Subsequent open_request() also reports ConnectionEnd::Panicked without panicking.
    let mut open_fut = pin!(client.open_request());
    assert!(matches!(
        open_fut
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(OpenRequestError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        }))
    ));

    // When client_driver is polled afterwards, it still returns Poll::Ready(ConnectionEnd::Panicked).
    assert_eq!(
        Pin::new(&mut client_driver).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(ConnectionEnd::Panicked)
    );
    drop(client_driver);
    let _ = server_shared;
}

#[test]
fn panicking_proof_never_enters_or_poisons_driver() {
    let client_drops = Arc::new(AtomicUsize::new(0));
    let server_drops = Arc::new(AtomicUsize::new(0));
    let (client_shared, client, _, server_shared, server, _) =
        tracked_pair(client_drops.clone(), server_drops.clone());

    settle_drivers(&client_shared, &server_shared);

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.lend_connection::<Cap<PanickingProofCap>, (), _>(|_| {
            unreachable!("closure must not run if proof panics");
        });
    }));
    assert!(panicked.is_err());

    // Driver is completely unharmed!
    assert_eq!(client_drops.load(Ordering::SeqCst), 0);
    assert_eq!(client.end(), None);
    let mut open_fut = pin!(client.open_request());
    let Poll::Ready(Ok(BidirectionalStream { mut send, .. })) = open_fut
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("open_request must succeed after diverging proof");
    };
    assert!(matches!(
        pin!(HeadersFrame(&get_request()).encode_into(send.part_mut::<hatate_connection::Http>()))
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(()))
    ));
    let _ = server;
}

#[test]
fn writer_and_reader_after_panic_return_panicked_without_cascading() {
    let client_drops = Arc::new(AtomicUsize::new(0));
    let server_drops = Arc::new(AtomicUsize::new(0));
    let (client_shared, client, _, server_shared, server, _) =
        tracked_pair(client_drops, server_drops);
    settle_drivers(&client_shared, &server_shared);

    let Poll::Ready(Ok(BidirectionalStream {
        receive: reader,
        send: mut writer,
    })) = pin!(client.open_request()).poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("open_request must succeed");
    };

    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.lend_connection::<Ref<tracker::TrackState>, (), _>(|_| panic!("boom"));
    }));
    assert!(panicked.is_err());
    assert_eq!(client.end(), Some(ConnectionEnd::Panicked));

    assert!(matches!(
        pin!(
            HeadersFrame(&get_request()).encode_into(writer.part_mut::<hatate_connection::Http>())
        )
        .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(WriteRequestStreamError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        }))
    ));
    // Dropping reader and writer after panic does not panic (CancelOnDrop / CloseSendSideOnDrop).
    drop(writer);
    drop(reader);
    let _ = server;
}

#[test]
fn a_failed_loan_closes_queues_before_the_first_driver_poll() {
    for client_side in [true, false] {
        let (_c, client, layer, _s, server, _) = tracked_pair(Arc::default(), Arc::default());
        let handle = if client_side { &client } else { &server };
        layer.limit_bidirectional_streams(0);
        let (count, waker) = counting_waker();
        let cx = &mut Context::from_waker(&waker);
        let mut opening = pin!(client.open_request());
        if client_side {
            assert!(opening.as_mut().poll(cx).is_pending());
            assert_eq!(count.woken(), 0);
        }
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            handle.lend_connection::<Ref<tracker::TrackState>, (), _>(|_| panic!("failed loan"));
        }));
        assert!(panic.is_err());
        let end = ConnectionEndedError {
            end: ConnectionEnd::Panicked,
        };
        if client_side {
            assert!(count.woken() > 0);
            assert!(matches!(opening.poll(cx),
                Poll::Ready(Err(OpenRequestError::ConnectionEnded { source })) if source == end));
        } else {
            assert!(matches!(pin!(server.accept_request()).poll(cx),
                Poll::Ready(Err(AcceptRequestError::ConnectionEnded { source })) if source == end));
        }
        assert_eq!(
            pin!(handle.peer_settings(|_| ())).poll(cx),
            Poll::Ready(Err(end))
        );
        assert_eq!(
            layer.closed(),
            Some((client_side, ErrorCode::H3_INTERNAL_ERROR))
        );
    }
}
