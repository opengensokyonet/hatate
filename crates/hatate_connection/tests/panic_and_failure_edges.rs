//! Edge-case tests for connection teardown and panic recovery:
//! - `ConnectionEnd::Failed` real wire-error teardown
//! - Panic inside `Driver::poll` from a driver call
//! - `PanickingProofCap` in `lend_connection_with` and on `Ended` connections
//! - `Arc<Mutex<...>>` poisoned mutex recovery across threads
//! - In-flight `open_request()` blocked on stream quota waking with `Panicked`,
//!   and a write of `Data` / `DataFrameWriter` returning `ConnectionEnd::Panicked`
#![feature(impl_trait_in_assoc_type)]

mod empty_part;

use nitori_codec::EncodeInto as _;
use std::{
    future::{Future, poll_fn},
    marker::PhantomData,
    pin::{Pin, pin},
    rc::Rc,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Wake, Waker},
};

use hatate_connection::{
    AcceptRequestError, ConnectionChoices, ConnectionComposition, ConnectionConfig, ConnectionCore,
    ConnectionDriver, ConnectionHandle, Data, Headers, HeadersFrame, Http, LayerChoices,
    OpenRequestError, PseudoHeaders, RemainsOfPart, RequestPseudoHeaders, WriteRequestStreamError,
    driver_declarations::{Connection, ConnectionStart, LocalSide},
    error::{ConnectionEnd, ConnectionEndedError},
    protocol::{
        DivideLocal, DividedLocal, Part, PartKeeps, PartStart, TrackRequestStreams,
        stream_ends::PartStreamEnds,
    },
    quic::BidirectionalStream,
    test_support::{MemoryLayer, memory_layers},
};
use hatate_wire::{Role, error_code::ErrorCode, settings::set::SettingList};
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    method::Method,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_call::{LentAccess, call};
use nitori_driver::nitori_hetero::list::List0;
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanNeeds as _},
    capability::Capability,
    component::{ArgsOf, Build, Component, Part as DriverPart, PartList},
    driver::{AuthorizedCapability, ExternalAuthority},
    export_needs,
    id::Numbered,
    need::{Cap, Pos, Ref, View},
    nitori_hetero::{List, list::list},
    part,
};
use nitori_io::{FlushHostExt as _, adapters::UnitWriteBuffer, calls::WriteAllHostExt as _};

mod tracker {
    use super::*;

    /// Makes the call panic in the driver's next poll.
    #[derive(Default)]
    pub struct PanicSwitch {
        on: AtomicBool,
        call: Mutex<Option<Waker>>,
    }
    impl PanicSwitch {
        pub fn turn_on(&self) {
            self.on.store(true, Ordering::SeqCst);
            if let Some(call) = self.call.lock().unwrap().take() {
                call.wake();
            }
        }
    }

    #[derive(Numbered)]
    pub struct TrackPart;

    crate::empty_part::no_streams!(TrackPart);

    #[derive(Clone, Default)]
    pub struct TrackLocal {
        pub drop_count: Arc<AtomicUsize>,
        pub panic_on_poll: Option<Arc<PanicSwitch>>,
        pub panic_on_take_kept: Option<Arc<AtomicBool>>,
    }

    #[derive(Clone)]
    pub struct TrackDriverArgs {
        pub drop_count: Arc<AtomicUsize>,
        pub panic_on_poll: Option<Arc<PanicSwitch>>,
        pub panic_on_take_kept: Option<Arc<AtomicBool>>,
    }

    impl DivideLocal<(), TrackDriverArgs> for TrackLocal {
        fn divide_local(self) -> DividedLocal<(), TrackDriverArgs> {
            DividedLocal {
                settings: (),
                driver_args: TrackDriverArgs {
                    drop_count: self.drop_count,
                    panic_on_poll: self.panic_on_poll,
                    panic_on_take_kept: self.panic_on_take_kept,
                },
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
        type DriverArgs = TrackDriverArgs;

        fn local_slots((): (), _role: Role) -> <List0 as SettingList>::Slots {
            <List0 as SettingList>::empty()
        }
    }

    #[derive(Numbered)]
    pub struct TrackState {
        drop_count: Arc<AtomicUsize>,
        panic_on_poll: Option<Arc<PanicSwitch>>,
        panic_on_take_kept: Option<Arc<AtomicBool>>,
    }

    impl Drop for TrackState {
        fn drop(&mut self) {
            self.drop_count.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[derive(Clone, Copy)]
    pub struct TrackAuthority(());

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct TrackRemains {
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
            type Args = TrackDriverArgs;
            components [Connection<T>: [TrackState]];
            calls [Connection<T>: [PanicPollCall<T>]];
        }
    }

    #[export_needs(export)]
    impl<T: ConnectionComposition, L: PartList<L>> Build<TrackDriverPart<T>, L, Connection<T>>
        for TrackState
    {
        fn build<P: Pos>(
            _: &mut ConnectionStart<T>,
            own: &TrackDriverArgs,
            _: &ArgsOf<L>,
            _: View<'_, Self::BuildNeeds, P>,
        ) -> Self {
            Self {
                drop_count: Arc::clone(&own.drop_count),
                panic_on_poll: own.panic_on_poll.clone(),
                panic_on_take_kept: own.panic_on_take_kept.clone(),
            }
        }
    }

    #[export_needs(export)]
    impl<T: ConnectionComposition, L: PartList<L>> Component<TrackDriverPart<T>, L, Connection<T>>
        for TrackState
    {
    }

    #[export_needs(export)]
    impl<T: ConnectionComposition, Q: Composition> CallKind<Q, Connection<T>> for PanicPollCall<T> {
        type Needs = List![Ref<TrackState>];
        type Plan = Declared<Self>;
        type Op = Self;

        fn start(_: &mut ConnectionStart<T>) -> Self {
            PanicPollCall::new()
        }
    }

    #[call]
    pub async fn panic_poll_call<
        T: ConnectionComposition,
        W: CallFamily<C = PanicPollCall<T>, K = Connection<T>>,
    >(
        host: &mut impl LentAccess<Family = W>,
    ) {
        let switch = host.with(|mut view| {
            let nitori_driver::nitori_hetero::list_pat![state] = view.needs();
            state.panic_on_poll.clone()
        });
        let Some(switch) = switch else {
            return;
        };
        poll_fn(|cx| {
            *switch.call.lock().unwrap() = Some(cx.waker().clone());
            if switch.on.load(Ordering::SeqCst) {
                panic!("boom inside driver poll");
            }
            Poll::<()>::Pending
        })
        .await;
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
            let should_panic = driver
                .lend::<Ref<TrackState>, _>(|state| {
                    state
                        .panic_on_take_kept
                        .as_ref()
                        .is_some_and(|flag| flag.load(Ordering::SeqCst))
                })
                .unwrap_or(false);
            if should_panic {
                panic!("boom inside PartKeeps::take_kept");
            }
            driver
                .lend::<Ref<TrackState>, _>(|_| TrackRemains { extracted: true })
                .unwrap_or_default()
        }
    }

    pub mod declarations {
        #[nitori_driver::reexport_declarations(CallKind)]
        pub use super::PanicPollCall;
        #[nitori_driver::reexport_declarations(part)]
        pub use super::TrackDriverPart;
        #[nitori_driver::reexport_declarations(Build, Component)]
        pub use super::TrackState;
    }

    #[doc(hidden)]
    #[macro_export]
    macro_rules! __edge_track_part_entry {
        ([$($next:tt)+] [$($state:tt)*]) => {
            $($next)+! {
                $($state)*
                [ext { use $crate::tracker::declarations::*; } [TrackDriverPart<T>]]
            }
        };
    }
    pub use crate::__edge_track_part_entry as TrackPart;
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

#[test]
fn connection_end_failed_tears_down_tree_and_keeps_summary() {
    let client_drops = Arc::new(AtomicUsize::new(0));
    let server_drops = Arc::new(AtomicUsize::new(0));
    let (client_layer, server_layer) = memory_layers();
    let client_shared = Rc::new(hatate_connection::test_support::Driven::new(
        ConnectionCore::<Tracked>::with_settings(
            client_layer.clone(),
            Role::Client,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                tracker::TrackLocal {
                    drop_count: client_drops,
                    panic_on_poll: None,
                    panic_on_take_kept: None,
                }
            ]),
        )
        .unwrap(),
    ));
    let server_shared = Rc::new(hatate_connection::test_support::Driven::new(
        ConnectionCore::<Tracked>::with_settings(
            server_layer,
            Role::Server,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                tracker::TrackLocal {
                    drop_count: server_drops.clone(),
                    panic_on_poll: None,
                    panic_on_take_kept: None,
                }
            ]),
        )
        .unwrap(),
    ));
    let server = ConnectionHandle::new(server_shared.clone()).unwrap();

    settle_drivers(&client_shared, &server_shared);
    assert!(server.peer_settings_received());
    assert_eq!(server_drops.load(Ordering::SeqCst), 0);

    // Send a DATA frame first on a request stream -> protocol error H3_FRAME_UNEXPECTED.
    let raw = client_layer.open_bidirectional();
    raw.send.write(&[0x00, 0x02, b'h', b'i']);

    let (_, s_end) = settle_drivers(&client_shared, &server_shared);
    let Some(s_end) = s_end else {
        panic!("expected server driver to finish with ConnectionEnd::Failed");
    };
    assert!(
        matches!(s_end, ConnectionEnd::Failed { .. }),
        "expected ConnectionEnd::Failed, got {s_end:?}"
    );
    assert_eq!(server.end(), Some(s_end.clone()));
    assert_eq!(server_drops.load(Ordering::SeqCst), 1);
    assert!(server.peer_settings_received());

    server.lend_connection::<List![], tracker::TrackRemains, _>(|loan| match loan {
        hatate_connection::ConnectionLoan::Live(_) => panic!("tree must be dropped"),
        hatate_connection::ConnectionLoan::Ended(ended) => {
            assert_eq!(ended.end, s_end);
            assert!(ended.kept.extracted);
        }
    });
}

#[test]
fn panic_inside_driver_poll_tears_down_tree_closes_layer_and_ends_panicked() {
    let drops = Arc::new(AtomicUsize::new(0));
    let panic_switch = Arc::new(tracker::PanicSwitch::default());
    let (peer_layer, layer) = memory_layers();
    let driver_shared = Rc::new(hatate_connection::test_support::Driven::new(
        ConnectionCore::<Tracked>::with_settings(
            layer.clone(),
            Role::Server,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                tracker::TrackLocal {
                    drop_count: drops.clone(),
                    panic_on_poll: Some(panic_switch.clone()),
                    panic_on_take_kept: None,
                }
            ]),
        )
        .unwrap(),
    ));
    let handle = ConnectionHandle::new(driver_shared.clone()).unwrap();

    assert!(
        Pin::new(&mut *driver_shared.driver())
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert_eq!(drops.load(Ordering::SeqCst), 0);

    panic_switch.turn_on();
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ =
            Pin::new(&mut *driver_shared.driver()).poll(&mut Context::from_waker(Waker::noop()));
    }));
    assert!(panicked.is_err());

    // Subsequent end() probe tears down the panicked driver, drops the tree, and closes the layer.
    assert_eq!(handle.end(), Some(ConnectionEnd::Panicked));
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(layer.closed(), Some((true, ErrorCode::H3_INTERNAL_ERROR)));
    assert_eq!(
        Pin::new(&mut *driver_shared.driver()).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(ConnectionEnd::Panicked)
    );
    let _ = peer_layer;
}

#[test]
fn panicking_proof_on_lend_connection_with_and_on_ended_connections() {
    let drops = Arc::new(AtomicUsize::new(0));
    let (client_layer, server_layer) = memory_layers();
    let client_shared = Rc::new(hatate_connection::test_support::Driven::new(
        ConnectionCore::<Tracked>::with_settings(
            client_layer,
            Role::Client,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                tracker::TrackLocal {
                    drop_count: drops.clone(),
                    panic_on_poll: None,
                    panic_on_take_kept: None,
                }
            ]),
        )
        .unwrap(),
    ));
    let server_shared = Rc::new(hatate_connection::test_support::Driven::new(
        ConnectionCore::<Tracked>::with_settings(
            server_layer,
            Role::Server,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                tracker::TrackLocal {
                    drop_count: Arc::new(AtomicUsize::new(0)),
                    panic_on_poll: None,
                    panic_on_take_kept: None,
                }
            ]),
        )
        .unwrap(),
    ));
    let client = ConnectionHandle::new(client_shared.clone()).unwrap();

    settle_drivers(&client_shared, &server_shared);

    // Live connection: panicking proof in lend_connection_with never enters or poisons driver.
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.lend_connection_with::<Cap<PanickingProofCap>, (), _>((), (), |_| {
            unreachable!("closure must not run");
        });
    }));
    assert!(res.is_err());
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert_eq!(client.end(), None);

    // Close cleanly, then verify proof is still evaluated in Ended branch!
    client.close(ErrorCode::H3_NO_ERROR).unwrap();
    settle_drivers(&client_shared, &server_shared);
    assert_eq!(
        client.end(),
        Some(ConnectionEnd::Closed {
            code: ErrorCode::H3_NO_ERROR
        })
    );
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.lend_connection::<Cap<PanickingProofCap>, (), _>(|_| {
                unreachable!("proof must run even when ended");
            });
        }))
        .is_err()
    );
    assert!(
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            client.lend_connection_with::<Cap<PanickingProofCap>, (), _>((), (), |_| {
                unreachable!("proof must run even when ended");
            });
        }))
        .is_err()
    );
}

#[test]
fn a_panic_on_another_thread_tears_down_cleanly_also_when_it_poisons_the_mutex() {
    for poisons in [false, true] {
        panic_on_another_thread(poisons);
    }
}

fn panic_on_another_thread(poisons: bool) {
    let drops = Arc::new(AtomicUsize::new(0));
    let (_peer, layer) = memory_layers();
    let shared = Arc::new(Mutex::new(
        ConnectionCore::<Tracked>::with_settings(
            layer.clone(),
            Role::Server,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                tracker::TrackLocal {
                    drop_count: drops.clone(),
                    panic_on_poll: None,
                    panic_on_take_kept: None,
                }
            ]),
        )
        .unwrap(),
    ));
    let mut driver = ConnectionDriver::new(shared.clone()).unwrap();
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    assert!(
        Pin::new(&mut driver)
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );

    let (thread_handle, thread_shared) = (handle.clone(), shared.clone());
    let joined = std::thread::spawn(move || {
        if poisons {
            let mut driver = thread_shared.lock().unwrap();
            driver.lend::<Ref<LocalSide>, ()>(|_| panic!("while the application has the lock"));
        } else {
            thread_handle.lend_connection::<Ref<LocalSide>, (), _>(|_| {
                panic!("in an operation of the handle");
            });
        }
    })
    .join();
    assert!(joined.is_err());
    assert_eq!(shared.is_poisoned(), poisons);

    // nitori_sync takes a poisoned Mutex all the same, tears down tree cleanly, and completes with Panicked.
    assert_eq!(handle.end(), Some(ConnectionEnd::Panicked));
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert_eq!(layer.closed(), Some((true, ErrorCode::H3_INTERNAL_ERROR)));
    assert_eq!(
        Pin::new(&mut driver).poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(ConnectionEnd::Panicked)
    );
}

#[test]
fn inflight_open_request_wakes_with_panicked_and_write_data_fails() {
    let drops = Arc::new(AtomicUsize::new(0));
    let (client_layer, server_layer) = memory_layers();
    let client_shared = Rc::new(hatate_connection::test_support::Driven::new(
        ConnectionCore::<Tracked>::with_settings(
            client_layer.clone(),
            Role::Client,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                tracker::TrackLocal {
                    drop_count: drops.clone(),
                    panic_on_poll: None,
                    panic_on_take_kept: None,
                }
            ]),
        )
        .unwrap(),
    ));
    let server_shared = Rc::new(hatate_connection::test_support::Driven::new(
        ConnectionCore::<Tracked>::with_settings(
            server_layer,
            Role::Server,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                tracker::TrackLocal {
                    drop_count: Arc::new(AtomicUsize::new(0)),
                    panic_on_poll: None,
                    panic_on_take_kept: None,
                }
            ]),
        )
        .unwrap(),
    ));
    let client = ConnectionHandle::new(client_shared.clone()).unwrap();

    settle_drivers(&client_shared, &server_shared);

    // Open one request stream while quota allows 1, and send its request headers.
    client_layer.limit_bidirectional_streams(1);
    let Poll::Ready(Ok(BidirectionalStream {
        receive: _open_reader,
        send: mut open_writer,
    })) = pin!(client.open_request()).poll(&mut Context::from_waker(Waker::noop()))
    else {
        panic!("first open_request must succeed");
    };
    assert!(matches!(
        pin!(
            HeadersFrame(&get_request())
                .encode_into(open_writer.part_mut::<hatate_connection::Http>())
        )
        .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Ok(()))
    ));

    // A second open_request() blocks waiting for stream quota on layer.open_bidirectional().
    let (open_woken, open_waker) = counting_waker();
    let mut blocked_open = pin!(client.open_request());
    assert!(
        blocked_open
            .as_mut()
            .poll(&mut Context::from_waker(&open_waker))
            .is_pending()
    );

    // Panic tears down the tree and closes the underlying layer, waking blocked open_request().
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        client.lend_connection::<Ref<LocalSide>, (), _>(|_| {
            panic!("boom while open_request is waiting");
        });
    }));
    assert!(panicked.is_err());
    assert_eq!(client.end(), Some(ConnectionEnd::Panicked));
    assert!(open_woken.woken() >= 1);
    assert!(matches!(
        blocked_open
            .as_mut()
            .poll(&mut Context::from_waker(&open_waker)),
        Poll::Ready(Err(OpenRequestError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        }))
    ));

    // Writing DATA frames on the already-open stream fails cleanly with ConnectionEnd::Panicked.
    assert!(matches!(
        pin!(Data(&b"payload"[..]).encode_into(open_writer.part_mut::<hatate_connection::Http>()))
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(WriteRequestStreamError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        }))
    ));
    {
        let mut buf = pin!(
            UnitWriteBuffer::new(
                open_writer
                    .part_mut::<hatate_connection::Http>()
                    .data_frame_writer(),
                [0u8; 16]
            )
            .unwrap()
        );
        assert!(matches!(
            pin!(buf.as_mut().write_all(&b"buffered"[..], ()))
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(()))
        ));
        assert!(matches!(
            pin!(buf.as_mut().flush()).poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(WriteRequestStreamError::ConnectionEnded {
                source: ConnectionEndedError {
                    end: ConnectionEnd::Panicked
                }
            }))
        ));
    }
    assert!(matches!(
        open_writer.take::<hatate_connection::Http>().value.finish(),
        Err(
            hatate_connection::FinishRequestStreamError::ConnectionEnded {
                source: ConnectionEndedError {
                    end: ConnectionEnd::Panicked
                }
            }
        )
    ));
}

#[test]
fn take_kept_panic_unwinds_into_panicked_and_wakes_accept_and_peer_settings() {
    let drops = Arc::new(AtomicUsize::new(0));
    let panic_on_take_kept = Arc::new(AtomicBool::new(false));
    let (_peer_layer, layer) = memory_layers();
    let shared = Rc::new(hatate_connection::test_support::Driven::new(
        ConnectionCore::<Tracked>::with_settings(
            layer,
            Role::Server,
            ConnectionConfig::default(),
            hatate_connection::protocol::PartLocals(list![
                (),
                tracker::TrackLocal {
                    drop_count: drops.clone(),
                    panic_on_poll: None,
                    panic_on_take_kept: Some(panic_on_take_kept.clone()),
                }
            ]),
        )
        .unwrap(),
    ));
    let handle = ConnectionHandle::new(shared.clone()).unwrap();
    let mut driver = shared.take_driver();
    assert!(
        Pin::new(&mut driver)
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );

    let (accept_woken, accept_waker) = counting_waker();
    let mut accept_fut = pin!(handle.accept_request());
    assert!(
        accept_fut
            .as_mut()
            .poll(&mut Context::from_waker(&accept_waker))
            .is_pending()
    );

    let (settings_woken, settings_waker) = counting_waker();
    let mut settings_fut = pin!(handle.peer_settings(|_| ()));
    assert!(
        settings_fut
            .as_mut()
            .poll(&mut Context::from_waker(&settings_waker))
            .is_pending()
    );

    panic_on_take_kept.store(true, Ordering::SeqCst);
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        drop(driver);
    }));
    assert!(panicked.is_err());

    assert_eq!(handle.end(), Some(ConnectionEnd::Panicked));
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    assert!(accept_woken.woken() >= 1);
    assert!(settings_woken.woken() >= 1);

    assert!(matches!(
        accept_fut
            .as_mut()
            .poll(&mut Context::from_waker(&accept_waker)),
        Poll::Ready(Err(AcceptRequestError::ConnectionEnded {
            source: ConnectionEndedError {
                end: ConnectionEnd::Panicked
            }
        }))
    ));
    assert!(matches!(
        settings_fut
            .as_mut()
            .poll(&mut Context::from_waker(&settings_waker)),
        Poll::Ready(Err(ConnectionEndedError {
            end: ConnectionEnd::Panicked
        }))
    ));
}
