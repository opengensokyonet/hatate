//! Connection teardown cancels the directions of a datagram abort that
//! the application has not yet acted on. Keep the raw peer ends so the
//! layer closing cannot mask a late STOP_SENDING or RESET_STREAM.
use std::{
    cell::RefCell,
    pin::{Pin, pin},
    rc::Rc,
    task::{Context, Poll, Waker},
};

use bytes::Bytes;
use hatate_connection::{
    Client, ConnectionConfig, ConnectionCore, ConnectionHandle, Data, HeadersFrame, Http,
    LayerChoices, PseudoHeaders, ReadRequestStreamError, ReceiveEnd, RequestPseudoHeaders,
    RequestStreamFrame, RequestStreamRole, SendEnd, SharedConnection, WriteRequestStreamError,
    error::ConnectionEnd,
    quic::{BidirectionalStream, DatagramLayer as _},
    test_support::{MemoryBidirectionalStream, MemoryLayer, memory_layers},
};
use hatate_connection_datagram::{Config, HttpDatagramControl as _, Part};
use hatate_connection_extended_connect::Headers;
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_datagram::H3_DATAGRAM_ERROR;
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    method::Method,
    status::StatusCode,
    token::Token,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_codec::EncodeInto as _;
use nitori_driver::nitori_hetero::{list::list, sum::Sum2};

struct Datagrams;
hatate_connection::composition!(
    impl for Datagrams: LayerChoices<MemoryLayer>,
    [Http, hatate_connection_extended_connect::Part, Part]
);
type Shared = Rc<hatate_connection::test_support::Driven<Datagrams>>;
struct Driving(Shared);
impl Future for Driving {
    type Output = hatate_connection::error::ConnectionEnd;
    fn poll(self: Pin<&mut Self>, cx: &mut core::task::Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut *self.0.driver()).poll(cx)
    }
}
impl Drop for Driving {
    fn drop(&mut self) {
        drop(self.0.take_driver())
    }
}

type Stream<R, S = Shared> = BidirectionalStream<ReceiveEnd<S, R>, SendEnd<S, R>>;

// HEADERS with a static QPACK section for :status 200.
const OK: &[u8] = &[1, 3, 0, 0, 0xd9];

fn field<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

fn poll<F: Future>(future: F) -> Poll<F::Output> {
    pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

fn complete<F: Future>(driver: &mut Driving, future: F) -> F::Output {
    let mut task = pin!(future);
    for _ in 0..50 {
        if let Poll::Ready(out) = poll(task.as_mut()) {
            return out;
        }
        assert!(poll(&mut *driver).is_pending());
    }
    panic!("the request setup did not complete")
}

#[derive(Clone, Copy)]
enum End {
    Close,
    DriverDropped,
}

#[derive(Clone, Copy)]
enum First {
    Neither,
    Read,
    Write,
}

struct Case {
    shared: Shared,
    peer: MemoryLayer,
    driver: Driving,
}

impl Case {
    fn new(role: Role) -> Self {
        let (client, server) = memory_layers();
        let (layer, peer) = match role {
            Role::Client => (client, server),
            Role::Server => (server, client),
        };
        let shared = Rc::new(hatate_connection::test_support::Driven::new(
            ConnectionCore::<Datagrams>::with_settings(
                layer,
                role,
                ConnectionConfig::default(),
                hatate_connection::protocol::PartLocals(list![
                    (),
                    hatate_connection_extended_connect::Settings::enabled(),
                    Config::enabled()
                ]),
            )
            .unwrap(),
        ));
        let mut driver = Driving(shared.clone());
        let handle = ConnectionHandle::new(shared.clone()).unwrap();
        // Control stream, SETTINGS, ENABLE_CONNECT_PROTOCOL = 1, H3_DATAGRAM = 1.
        peer.open_unidirectional()
            .write(&[0, 4, 4, 0x08, 1, 0x33, 1]);
        complete(&mut driver, handle.peer_settings(|_| ())).unwrap();
        Self {
            shared,
            peer,
            driver,
        }
    }

    /// The client sends an ordinary request, which has no datagram semantics.
    fn open<S>(&mut self, shared: S) -> (Stream<Client, S>, MemoryBidirectionalStream)
    where
        S: SharedConnection<Choices = LayerChoices<MemoryLayer>, Composition = Datagrams>,
    {
        let get = RequestPseudoHeaders::Standard {
            method: field(Method::GET),
            scheme: field(Scheme::HTTPS),
            authority: Some(field(Authority::new(b"x").unwrap())),
            path: field(PathAndQuery::ROOT),
        };
        self.request(shared, Sum2::V0(get))
    }

    /// The client sends an extended CONNECT, whose datagram semantics are open
    /// until the application uses or forbids its datagrams.
    fn open_undecided<S>(&mut self, shared: S) -> (Stream<Client, S>, MemoryBidirectionalStream)
    where
        S: SharedConnection<Choices = LayerChoices<MemoryLayer>, Composition = Datagrams>,
    {
        let connect = ExtendedConnect {
            method_indexing: FieldIndexing::Allow,
            protocol: field(Token::from_static("u").unwrap()),
            scheme: field(Scheme::HTTPS),
            authority: Some(field(Authority::new(b"x").unwrap())),
            path: field(PathAndQuery::ROOT),
        };
        self.request(shared, Sum2::V1(connect))
    }

    fn request<S>(
        &mut self,
        shared: S,
        request: Sum2<RequestPseudoHeaders, ExtendedConnect>,
    ) -> (Stream<Client, S>, MemoryBidirectionalStream)
    where
        S: SharedConnection<Choices = LayerChoices<MemoryLayer>, Composition = Datagrams>,
    {
        let handle = ConnectionHandle::new(shared).unwrap();
        let mut stream = complete(&mut self.driver, handle.open_request()).unwrap();
        let head = Headers {
            pseudo: PseudoHeaders::Request(request),
            fields: FieldSection::new(),
        };
        complete(
            &mut self.driver,
            HeadersFrame(head).encode_into(stream.send.part_mut::<hatate_connection::Http>()),
        )
        .unwrap();
        (stream, self.peer.accept_bidirectional().unwrap())
    }

    fn receive_datagram(&mut self) {
        // The first request has Quarter Stream ID 0.
        self.peer
            .send_datagram(Bytes::from_static(&[0, b'x']))
            .unwrap();
        assert!(poll(&mut self.driver).is_pending());
    }

    fn check_teardown<R: RequestStreamRole>(
        mut self,
        mut stream: Stream<R>,
        peer: MemoryBidirectionalStream,
        first: First,
        end: End,
    ) {
        self.receive_datagram();
        let signals = || (peer.send.stopped(), peer.receive.reset_code());
        let aborted = (Some(H3_DATAGRAM_ERROR), Some(H3_DATAGRAM_ERROR));
        assert_eq!(signals(), aborted);
        match first {
            First::Neither => {}
            First::Read => {
                assert!(matches!(
                    poll(
                        stream
                            .receive
                            .part_mut::<hatate_connection::Http>()
                            .next_frame::<Headers>()
                    ),
                    Poll::Ready(Err(ReadRequestStreamError::RequestAborted {
                        source: hatate_connection::RequestAbortedError {
                            reason:
                                hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                        }
                    }))
                ));
            }
            First::Write => {
                assert!(matches!(
                    poll(
                        Data(*b"x").encode_into(stream.send.part_mut::<hatate_connection::Http>())
                    ),
                    Poll::Ready(Err(WriteRequestStreamError::RequestAborted {
                        source: hatate_connection::RequestAbortedError {
                            reason:
                                hatate_connection::protocol::RequestAbort::DatagramWithoutSemantics
                        }
                    }))
                ));
            }
        }

        let handle = ConnectionHandle::new(self.shared).unwrap();
        let cause = match end {
            End::Close => {
                let code = ErrorCode::H3_NO_ERROR;
                handle.close(code).unwrap();
                let actual = (0..50).find_map(|_| match poll(&mut self.driver) {
                    Poll::Ready(cause) => Some(cause),
                    Poll::Pending => None,
                });
                assert_eq!(actual, Some(ConnectionEnd::Closed { code }));
                ConnectionEnd::Closed { code }
            }
            End::DriverDropped => {
                drop(self.driver);
                ConnectionEnd::DriverDropped
            }
        };
        assert_eq!(handle.end(), Some(cause.clone()));
        assert_eq!(signals(), aborted);
        if !matches!(first, First::Read) {
            assert!(matches!(
                poll(stream.receive.part_mut::<hatate_connection::Http>().next_frame::<Headers>()),
                Poll::Ready(Err(ReadRequestStreamError::ConnectionEnded { source }))
                    if source.end == cause
            ));
        }
        if !matches!(first, First::Write) {
            assert!(matches!(
                poll(Data(*b"x").encode_into(stream.send.part_mut::<hatate_connection::Http>())),
                Poll::Ready(Err(WriteRequestStreamError::ConnectionEnded { source }))
                    if source.end == cause
            ));
        }
        assert_eq!(signals(), aborted);
    }
}

fn read_head<R, S>(case: &mut Case, stream: &mut Stream<R, S>)
where
    R: RequestStreamRole,
    S: SharedConnection<Choices = LayerChoices<MemoryLayer>, Composition = Datagrams>,
{
    assert!(matches!(
        complete(
            &mut case.driver,
            stream
                .receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        ),
        Ok(Some(RequestStreamFrame::Headers(_)))
    ));
}

#[test]
fn an_end_that_did_not_report_its_abort_reports_the_end_of_the_connection() {
    for end in [End::Close, End::DriverDropped] {
        for first in [First::Neither, First::Read, First::Write] {
            let mut server = Case::new(Role::Server);
            let peer = server.peer.open_bidirectional();
            // HEADERS with a static QPACK section for GET https://x/.
            peer.send
                .write(&[1, 8, 0, 0, 0xd1, 0xd7, 0xc1, 0x50, 1, b'x']);
            let handle = ConnectionHandle::new(server.shared.clone()).unwrap();
            let mut accepted = complete(&mut server.driver, handle.accept_request()).unwrap();
            read_head(&mut server, &mut accepted);
            let head = Headers {
                pseudo: PseudoHeaders::Response(field(StatusCode::new(200).unwrap())),
                fields: FieldSection::new(),
            };
            complete(
                &mut server.driver,
                HeadersFrame(head).encode_into(accepted.send.part_mut::<hatate_connection::Http>()),
            )
            .unwrap();
            server.check_teardown(accepted, peer, first, end);

            let mut client = Case::new(Role::Client);
            let (mut opened, peer) = client.open(client.shared.clone());
            peer.send.write(OK);
            read_head(&mut client, &mut opened);
            client.check_teardown(opened, peer, first, end);
        }
    }
}

#[test]
fn a_release_after_an_abort_leaves_its_code() {
    let mut client = Case::new(Role::Client);
    let (mut stream, peer) = client.open_undecided(client.shared.clone());
    client.receive_datagram();
    peer.send.write(OK);
    read_head(&mut client, &mut stream);
    let BidirectionalStream { receive, send } = stream;
    let receive = receive;
    receive
        .part::<hatate_connection_datagram::Part>()
        .forbid_datagrams()
        .unwrap();
    assert_eq!(peer.send.stopped(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(peer.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
    drop((receive, send));
    assert_eq!(peer.send.stopped(), Some(H3_DATAGRAM_ERROR));
    assert_eq!(peer.receive.reset_code(), Some(H3_DATAGRAM_ERROR));
}

#[path = "abort_order/amid.rs"]
mod amid;
#[path = "abort_order/ended.rs"]
mod ended;
#[path = "abort_order/handles.rs"]
mod handles;
#[path = "abort_order/let_go.rs"]
mod let_go;
#[path = "abort_order/waiting.rs"]
mod waiting;

// Return the connection after the builder finished a response, then let
// another owner drop its driver before the reader can borrow it again.
mod closing {
    use super::*;
    use hatate_connection::BuildHeaders;
    use iku_semantics::field::FieldLine;

    type Request = Sum2<RequestPseudoHeaders, ExtendedConnect>;

    std::thread_local! {
        static DECODED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    struct Head;

    impl BuildHeaders for Head {
        type Request = Request;
        type Output = ();
        type Error = !;

        fn begin(head: PseudoHeaders<Request>) -> Result<Self, !> {
            assert!(matches!(
                head,
                PseudoHeaders::Response(status) if status.value.get() == 200
            ));
            Ok(Self)
        }

        fn push(&mut self, _: FieldLine) -> Result<(), !> {
            Ok(())
        }

        fn finish(self, _: Option<WithIndexing<Authority>>) -> Result<(), !> {
            DECODED.set(true);
            Ok(())
        }
    }

    #[derive(Clone)]
    struct AfterDecode {
        shared: Shared,
        running: Rc<RefCell<Option<Driving>>>,
    }

    impl nitori_sync::MutState for AfterDecode {
        type State = ConnectionCore<Datagrams>;
        fn with_mut<U>(&mut self, f: impl FnOnce(&mut Self::State) -> U) -> U {
            nitori_sync::SharedState::with(self, f)
        }
    }
    impl nitori_sync::SharedState for AfterDecode {
        fn with<R>(&self, op: impl FnOnce(&mut ConnectionCore<Datagrams>) -> R) -> R {
            let result = nitori_sync::SharedState::with(&self.shared, op);
            if DECODED.take() {
                drop(self.running.borrow_mut().take().unwrap());
            }
            result
        }
    }

    #[test]
    fn teardown_after_decode_preserves_the_response_even_with_an_early_datagram() {
        for early in [false, true] {
            let mut case = Case::new(Role::Client);
            let running = Rc::new(RefCell::new(None));
            let (mut stream, peer) = case.open_undecided(AfterDecode {
                shared: case.shared.clone(),
                running: running.clone(),
            });
            if early {
                case.receive_datagram();
            }
            peer.send.write(OK);
            *running.borrow_mut() = Some(case.driver);
            let read = poll(
                stream
                    .receive
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Head>(),
            );
            assert!(running.borrow().is_none());
            assert_eq!(
                ConnectionHandle::new(case.shared).unwrap().end(),
                Some(ConnectionEnd::DriverDropped)
            );
            // Completing the final response cannot decline datagrams.
            // No abort was requested before the driver was released.
            assert!(matches!(
                read,
                Poll::Ready(Ok(Some(RequestStreamFrame::Headers(Ok(())))))
            ));
            assert_eq!(peer.send.stopped(), None);
            assert!(matches!(
                poll(Data(*b"x").encode_into(stream.send.part_mut::<hatate_connection::Http>())),
                Poll::Ready(Err(WriteRequestStreamError::ConnectionEnded { source }))
                    if source.end == ConnectionEnd::DriverDropped
            ));
            assert_eq!(peer.receive.reset_code(), None);
        }
    }
}
