//! HTTP/3 between a client and a server connection of sakuya, over a network in
//! memory and over UDP on the loopback interface: a request, HTTP datagrams on a
//! request stream, a WebTransport session, and requests in 0-RTT.
#![recursion_limit = "512"]

mod bad_network;
mod close_reasons;
mod credit;
mod endpoints;
mod ends;
mod local_transport;
mod session_credit;
mod views;
mod zero_rtt;

use core::{fmt::Debug, future::Future, pin::pin};

use std::{
    net::Ipv4Addr,
    num::NonZeroUsize,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::{Buf as _, Bytes};
use endpoints::{
    Limits, Service, Sessions,
    owned::{ClientComposition, Connected, Established, ServerComposition, in_memory, start},
    within,
};
use hatate_connection::{
    Client, ConnectionConfig, ConnectionCore, ConnectionDriver, ConnectionHandle, Data,
    HeadersFrame, Http, LayerChoices, PseudoHeaders, Removed, RequestPseudoHeaders,
    RequestStreamFrame, Server, error::ConnectionEnd, quic::BidirectionalStream,
};
use hatate_connection_datagram::DatagramLimitsAccess as _;
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{
    Commitment, Handshake, ReceivedClose, ResponseHeaders, RunningSession, Session, SessionEnd,
    SessionEvent,
};
use hatate_quic_sakuya::{DatagramHandles, LayerAdapter};
use hatate_wire::{Role, error_code::ErrorCode};
use hatate_wire_web_transport::StreamErrorCode;
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    method::Method,
    status::StatusCode,
    token::Token,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use nitori_call::Receiver;
use nitori_clock_tokio::TokioClock;
use nitori_codec::EncodeInto as _;
use nitori_hetero::{list::list, sum::Sum2};
use nitori_io::{
    Read, ReadChunk, ReadChunkExt as _, ReadChunkHostExt as _, ReceiveItemHostExt as _,
    calls::{SendHostExt as _, WriteAllError, WriteAllHostExt as _},
};

use sakuya_connection::prelude::*;
use sakuya_connection_datagram::application::{Datagrams, LocalDatagrams};
use sakuya_endpoint_v1::config::BindingDeclarations;
use sakuya_stream_v1::{
    connection::{CloseReason, ImmediateClose},
    send_options::{SendOptions, destination::AnyActiveLinkPath, urgency::Urgency},
};
use sakuya_udp_tokio::{UdpBinding, UdpBindingConfig, UdpBindingRequest, UdpLinkDriver};
use sakuya_var_int::VarInt;
use tokio::{
    task::{JoinHandle, LocalSet, spawn_local},
    time::timeout,
};

type Options = SendOptions<Urgency, AnyActiveLinkPath>;

fn options(urgency: u8) -> Options {
    SendOptions::new(Urgency::new(urgency).unwrap(), AnyActiveLinkPath)
}

/// The layer of a connection of sakuya that HTTP/3 runs on.
type Layer<C> = LayerAdapter<Established<C>, DatagramHandles<Established<C>>>;

/// The layer of the handle that sakuya gives.
fn quic_layer<L: Datagrams + LocalDatagrams + Clone>(
    handle: &L,
) -> LayerAdapter<L, DatagramHandles<L>>
where
    L::CloseCause: Debug,
{
    LayerAdapter::try_with_datagrams(handle.clone()).unwrap()
}

/// The configuration of HTTP/3 on that layer.
type Http3Config<C> = ConnectionConfig<LayerChoices<Layer<C>>>;

type Http3Handle<C> = ConnectionHandle<Arc<Mutex<ConnectionCore<C>>>>;

/// The session of a side of that connection.
type SessionOf<C, R> = RunningSession<
    Arc<Mutex<ConnectionCore<C>>>,
    R,
    hatate_connection_web_transport::LocalSession<Arc<Mutex<ConnectionCore<C>>>, R>,
>;

/// HTTP/3 with WebTransport for one side, on the connections of a composition
/// of sakuya: the type of the layer is different on each side.
macro_rules! http3 {
    ($(#[$attr:meta])* $http3:ident, $role:expr, $sakuya:ty) => {
        $(#[$attr])*
        struct $http3;
        hatate_connection::composition!(
            impl for $http3: LayerChoices<Layer<$sakuya>>,
            [
                Http,
                hatate_connection_extended_connect::Part,
                hatate_connection_datagram::Part,
                hatate_connection_web_transport::Part,
            ]
        );

        impl $http3 {
            /// Starts HTTP/3 on `layer`, driven by a task of its own.
            #[allow(dead_code, reason = "some of the compositions are always configured")]
            fn start(layer: Layer<$sakuya>) -> Http3Handle<Self> {
                Self::start_with(layer, hatate_connection_datagram::Config::enabled())
            }

            /// Starts HTTP/3 with `datagrams` for HTTP datagrams.
            #[allow(dead_code, reason = "some of the compositions are always configured")]
            fn start_with(
                layer: Layer<$sakuya>,
                datagrams: hatate_connection_datagram::Config,
            ) -> Http3Handle<Self> {
                Self::start_configured(layer, ConnectionConfig::default(), datagrams).0
            }

            /// Starts HTTP/3 with `config`, and gives the task that drives it
            /// as well.
            fn start_configured(
                layer: Layer<$sakuya>,
                config: Http3Config<$sakuya>,
                datagrams: hatate_connection_datagram::Config,
            ) -> (Http3Handle<Self>, JoinHandle<ConnectionEnd>) {
                Self::start_web_transport(layer,config,datagrams,hatate_connection_web_transport::Config::enabled())
            }
            fn start_web_transport(
                layer: Layer<$sakuya>,
                config: Http3Config<$sakuya>,
                datagrams: hatate_connection_datagram::Config,
                web_transport:hatate_connection_web_transport::Config,
            ) -> (Http3Handle<Self>, JoinHandle<ConnectionEnd>) {
                fn assert_send(_: &impl Send) {}

                let shared = Arc::new(Mutex::new(ConnectionCore::<Self>::with_settings(
                    layer,
                    $role,
                    config,
                    hatate_connection::protocol::PartLocals(list![
                        (),
                        hatate_connection_extended_connect::Settings::enabled(),
                        datagrams,
                        web_transport,
                    ]),
                ).unwrap()));
                let driver = hatate_connection::ConnectionDriver::new(shared.clone()).unwrap();
                assert_send(&driver);
                let driving = spawn_local(driver);
                (ConnectionHandle::new(shared).unwrap(), driving)
            }
        }
    };
}

use http3;

http3!(
    /// The client's HTTP/3.
    Http3Client,
    Role::Client,
    ClientComposition
);
http3!(
    /// The server's HTTP/3.
    Http3Server,
    Role::Server,
    ServerComposition
);

fn allow<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

fn get() -> Headers {
    standard_request(Method::GET)
}

fn standard_request(method: Method) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(Sum2::V0(RequestPseudoHeaders::Standard {
            method: allow(method),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(Authority::new(b"example.com").unwrap())),
            path: allow(PathAndQuery::ROOT),
        })),
        fields: FieldSection::new(),
    }
}

/// An extended CONNECT request for `protocol`.
fn connect_with(protocol: &'static str) -> Headers {
    Headers {
        pseudo: PseudoHeaders::Request(Sum2::V1(ExtendedConnect {
            method_indexing: FieldIndexing::Allow,
            protocol: allow(Token::from_static(protocol).unwrap()),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(Authority::new(b"example.com").unwrap())),
            path: allow(PathAndQuery::from_static("/resource").unwrap()),
        })),
        fields: FieldSection::new(),
    }
}

fn ok() -> Headers {
    Headers {
        pseudo: PseudoHeaders::Response(allow(StatusCode::new(200).unwrap())),
        fields: FieldSection::new(),
    }
}

/// More than the credit of a stream, and of the connection, at its start.
const ANSWER: usize = 3 << 20;

fn answer() -> Bytes {
    (0..ANSWER)
        .map(|index| u8::try_from(index % 251).unwrap())
        .collect()
}

/// Reads until the end or a failure.
pub async fn read_to_end<R>(mut stream: R) -> (Vec<u8>, Result<(), <R::Family as Read>::Error>)
where
    R: Receiver<Family: ReadChunk> + Unpin,
{
    let mut bytes = Vec::new();
    let room = NonZeroUsize::new(4096).unwrap();
    loop {
        match stream.read_chunk_unpin(room).await {
            Ok(Some(segment)) => {
                let mut chunk = segment.chunk;
                bytes.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            Ok(None) => return (bytes, Ok(())),
            Err(error) => return (bytes, Err(error)),
        }
    }
}

/// Sends a datagram again and again until `answered` ends: the network may lose
/// it, or the datagram that answers it.
async fn send_until<T>(mut send: impl FnMut(), answered: impl Future<Output = T>) -> T {
    let mut answered = pin!(answered);
    loop {
        send();
        if let Ok(answer) = timeout(Duration::from_millis(200), answered.as_mut()).await {
            return answer;
        }
    }
}

/// Runs HTTP/3 on both sides, with `serve` on the server's and `ask` on the
/// client's, and then closes the connection from the client.
async fn exchange(
    connected: Connected,
    serve: impl AsyncFnOnce(Http3Handle<Http3Server>) + 'static,
    ask: impl AsyncFnOnce(&Http3Handle<Http3Client>),
) {
    let Connected { client, server, .. } = &connected;
    let http = Http3Client::start(quic_layer(&client.layer));
    let serving = Http3Server::start(quic_layer(&server.layer));
    let served = spawn_local(async move { serve(serving).await });
    ask(&http).await;
    served.await.unwrap();
    close(&http, &server.connection).await;
}

/// Closes the connection from the client, and waits until `server` closed.
async fn close<S>(http: &Http3Handle<Http3Client>, server: &S)
where
    S: CloseConnection<CloseCause: Debug>,
{
    http.close(ErrorCode::H3_NO_ERROR).unwrap();
    let reason = server.closed().await;
    let CloseReason::Peer(ImmediateClose::Application(close)) = &reason else {
        panic!("the server's connection closed for {reason:?}");
    };
    assert_eq!(close.code.get(), ErrorCode::H3_NO_ERROR.value());
}

/// A request with a long answer.
async fn request(connected: Connected) {
    let serve = async |http: Http3Handle<Http3Server>| {
        let BidirectionalStream {
            mut receive,
            mut send,
        } = http.accept_request().await.unwrap();
        let head = receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap();
        let Some(RequestStreamFrame::Headers(head)) = head else {
            panic!("a request starts with its headers");
        };
        assert_eq!(head.unwrap(), get());
        HeadersFrame(ok())
            .encode_into(send.part_mut::<hatate_connection::Http>())
            .await
            .unwrap();
        Data(answer())
            .encode_into(send.part_mut::<hatate_connection::Http>())
            .await
            .unwrap();
        send.take::<hatate_connection::Http>()
            .value
            .finish()
            .unwrap();
    };
    exchange(connected, serve, async |http| {
        let BidirectionalStream {
            mut receive,
            mut send,
        } = http.open_request().await.unwrap();
        HeadersFrame(get())
            .encode_into(send.part_mut::<hatate_connection::Http>())
            .await
            .unwrap();
        send.take::<hatate_connection::Http>()
            .value
            .finish()
            .unwrap();
        let head = receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap();
        assert!(matches!(head, Some(RequestStreamFrame::Headers(_))));
        let mut received = Vec::new();
        while let Some(frame) = receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap()
        {
            let RequestStreamFrame::Data(mut payload) = frame else {
                panic!("an answer goes on with its content");
            };
            let room = NonZeroUsize::new(4096).unwrap();
            while let Some(segment) = payload.read_chunk(room).await.unwrap() {
                let mut chunk = segment.chunk;
                received.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
        }
        assert!(received == answer(), "{} bytes differ", received.len());
    })
    .await;
}

/// HTTP datagrams on the stream of a request, which the server sends back
/// until the client finishes the stream. The largest is as large as every link
/// path takes.
async fn datagrams(connected: Connected) {
    let serve = async |http: Http3Handle<Http3Server>| {
        let BidirectionalStream { mut receive, send } = http.accept_request().await.unwrap();
        let head = receive
            .part_mut::<hatate_connection::Http>()
            .next_frame::<Headers>()
            .await
            .unwrap();
        let Some(RequestStreamFrame::Headers(head)) = head else {
            panic!("a request starts with its headers");
        };
        assert_eq!(head.unwrap(), connect_with("connect-udp"));
        // datagrams may be sent once the client announced that it takes them
        http.peer_settings(|_| ()).await.unwrap();
        let Removed {
            value: mut arrived,
            rest,
        } = receive.take::<hatate_connection_datagram::Part>();
        let mut receive = rest.into_only();
        let Removed {
            value: mut sender,
            rest,
        } = send.take::<hatate_connection_datagram::Part>();
        let mut send = rest.into_only();
        HeadersFrame(ok()).encode_into(&mut send).await.unwrap();
        let echo = async {
            while let Some(datagram) = arrived.receive_item_unpin().await.unwrap() {
                sender.sync_send_unpin(datagram.value, ()).unwrap();
            }
        };
        let end = async {
            assert!(receive.next_frame::<Headers>().await.unwrap().is_none());
        };
        tokio::join!(echo, end);
        send.finish().unwrap();
    };
    exchange(connected, serve, async |http| {
        // an extended CONNECT request waits for the server to announce it
        http.peer_settings(|_| ()).await.unwrap();
        let BidirectionalStream { receive, send } = http.open_request().await.unwrap();
        let Removed {
            value: mut arrived,
            rest,
        } = receive.take::<hatate_connection_datagram::Part>();
        let mut receive = rest.into_only();
        let Removed {
            value: mut sender,
            rest,
        } = send.take::<hatate_connection_datagram::Part>();
        let mut send = rest.into_only();
        HeadersFrame(connect_with("connect-udp"))
            .encode_into(&mut send)
            .await
            .unwrap();
        let head = receive.next_frame::<Headers>().await.unwrap();
        assert!(matches!(head, Some(RequestStreamFrame::Headers(_))));

        let largest = sender.limits().unwrap().unwrap().guaranteed;
        assert!(largest > 1000, "{largest} bytes fit a datagram");
        for length in [0, 1, 1000, largest] {
            let payload = answer().slice(..length);
            let returned = async {
                loop {
                    let datagram = arrived.receive_item_unpin().await.unwrap().unwrap().value;
                    if datagram == payload {
                        break;
                    }
                    // a second answer to an earlier one, which was sent again
                    assert!(datagram.len() < length && payload.starts_with(&datagram));
                }
            };
            let send = || sender.sync_send_unpin(payload.clone(), ()).unwrap();
            send_until(send, returned).await;
        }

        send.finish().unwrap();
        let end = receive.next_frame::<Headers>().await.unwrap();
        assert!(end.is_none());
        while let Some(datagram) = arrived.receive_item_unpin().await.unwrap() {
            let datagram = datagram.value;
            assert!(datagram.len() <= largest && answer().starts_with(&datagram));
        }
    })
    .await;
}

/// Accepts the request of the client, and establishes a session on it.
async fn accept_session(http: &Http3Handle<Http3Server>) -> SessionOf<Http3Server, Server> {
    let mut request = http.accept_request().await.unwrap();
    let head = request
        .receive
        .part_mut::<hatate_connection::Http>()
        .next_frame::<Headers>()
        .await
        .unwrap();
    assert!(matches!(head, Some(RequestStreamFrame::Headers(_))));
    // the session takes what the client announced, which may arrive later
    http.peer_settings(|_| ()).await.unwrap();
    let session = Session::declare(request).unwrap();
    let Handshake::Established(running) = session.write_response(ok()).await.unwrap() else {
        panic!("expected establishment")
    };
    running.run_local()
}

/// Asks the server for a session, and waits until it is established.
async fn open_session(http: &Http3Handle<Http3Client>) -> SessionOf<Http3Client, Client> {
    // an extended CONNECT request waits for the server to announce it
    http.peer_settings(|_| ()).await.unwrap();
    let mut request = http.open_request().await.unwrap();
    HeadersFrame(connect_with("webtransport-h3"))
        .encode_into(request.send.part_mut::<hatate_connection::Http>())
        .await
        .unwrap();
    let session = Session::declare(request).unwrap();
    let head = session.read_response::<ResponseHeaders>().await.unwrap();
    assert_eq!(head.headers.unwrap().status().get(), 200);
    let Handshake::Established(running) = head.handshake else {
        panic!("expected establishment")
    };
    running.run_local()
}

/// The client ends a session, and closes the connection once the driver of the
/// session returned. The server reads the end of the session late, and gets it all
/// the same.
async fn session_ended_before_the_connection(connected: Connected) {
    let Connected { client, server, .. } = &connected;
    let http = Http3Client::start(quic_layer(&client.layer));
    let serving = Http3Server::start(quic_layer(&server.layer));
    let served = spawn_local(async move {
        let mut running = accept_session(&serving).await;
        // much longer than the client waits for an answer of the transport alone
        tokio::time::sleep(Duration::from_secs(5)).await;
        let (end, event) = tokio::join!(running.driver, running.reader.next_event());
        assert_eq!(end, SessionEnd::PeerClosed);
        assert!(matches!(
            event,
            Ok(SessionEvent::Closed(ReceivedClose::Fin))
        ));
    });
    let mut running = open_session(&http).await;
    running.writer.finish().unwrap();
    assert_eq!(running.driver.await, SessionEnd::LocallyClosed);
    close(&http, &server.connection).await;
    served.await.unwrap();
}

/// A WebTransport session with a datagram there and back, and unidirectional
/// streams which the client finishes, resets at an offset, and is asked to
/// stop.
async fn session(connected: Connected) {
    let serve = async |http: Http3Handle<Http3Server>| {
        let running = accept_session(&http).await;
        let session = &running.session;

        // the client opens its first stream once a datagram came back
        let mut arrived = session.datagram_receiver().clone();
        let mut sender = session.datagram_sender().clone();
        let echo = async {
            loop {
                let datagram = arrived.receive_item_unpin().await.unwrap().unwrap();
                sender.sync_send_unpin(datagram.value, ()).unwrap();
            }
        };
        let finished = tokio::select! {
            finished = session.accept_unidirectional() => finished.unwrap(),
            () = echo => unreachable!("the echo goes on"),
        };
        let (bytes, end) = read_to_end(finished).await;
        assert_eq!(bytes, b"finished");
        end.unwrap();

        let reset = session.accept_unidirectional().await.unwrap();
        let (bytes, end) = read_to_end(reset).await;
        assert!(bytes.starts_with(b"reliable"), "{bytes:?}");
        let error = end.unwrap_err();
        assert_eq!(error.application_code(), Some(StreamErrorCode::new(61)));

        let mut stopped = session.accept_unidirectional().await.unwrap();
        stopped.stop_sending(StreamErrorCode::new(62)).unwrap();
    };
    exchange(connected, serve, async |http| {
        let running = open_session(http).await;
        let session = &running.session;

        let mut arrived = session.datagram_receiver().clone();
        let mut sender = session.datagram_sender().clone();
        let ping = || {
            sender
                .sync_send_unpin(Bytes::from_static(b"ping"), ())
                .unwrap();
        };
        let datagram = send_until(ping, arrived.receive_item_unpin())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(datagram.value, "ping");

        let mut stream = session.open_unidirectional_with(options(0)).await.unwrap();
        stream
            .write_all_unpin(&b"finished"[..], options(6))
            .await
            .unwrap();
        stream.finish().unwrap();
        assert_eq!(stream.all_data_committed().await.unwrap(), Commitment::Fin);

        let mut stream = session.open_unidirectional().await.unwrap();
        stream
            .write_all_unpin(&b"reliable, and the rest"[..], ())
            .await
            .unwrap();
        let offset = VarInt::from_u32(8);
        let code = StreamErrorCode::new(61);
        stream.reset_at(code, offset).unwrap();
        assert_eq!(
            stream.all_data_committed().await.unwrap(),
            Commitment::Reset { code, offset }
        );

        let mut stream = session.open_unidirectional().await.unwrap();
        assert_eq!(stream.stopped().await.unwrap(), StreamErrorCode::new(62));
        let error = stream
            .write_all_unpin(&[0; 1024][..], ())
            .await
            .unwrap_err();
        let WriteAllError::Receiver { source, .. } = error else {
            panic!("the stream reports why it takes no more: {error:?}");
        };
        assert_eq!(source.application_code(), Some(StreamErrorCode::new(62)));
    })
    .await;
}

/// Runs the test on a local Tokio runtime, optionally starting with time paused.
pub fn run(paused: bool, test: impl Future<Output = ()>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(paused)
        .build()
        .unwrap();
    LocalSet::new().block_on(&runtime, within("the test ends", test));
}

fn loopback(config: UdpBindingConfig) -> UdpBinding<TokioClock> {
    UdpLinkDriver::new(TokioClock)
        .unwrap()
        .bind(
            &UdpBindingRequest::address(Ipv4Addr::LOCALHOST.into(), 0),
            config,
        )
        .unwrap()
}

async fn over_udp() -> Connected {
    start(
        &Sessions::new(),
        Service::default(),
        Limits::default(),
        |server| {
            let binding = loopback(UdpBindingConfig::server());
            let address = binding.local_address();
            let (_, driver) = server
                .add_accepting_binding(binding, BindingDeclarations::default())
                .unwrap();
            spawn_local(driver);
            address
        },
        async |client, server| {
            let (binding, driver) = client
                .add_connect_only_binding(
                    loopback(UdpBindingConfig::client()),
                    BindingDeclarations::default(),
                )
                .unwrap();
            spawn_local(driver);
            binding.connect_link(server).await.unwrap()
        },
    )
    .await
    .established()
    .await
}

#[test]
fn a_request_on_a_network_in_memory() {
    run(true, async { request(in_memory().await).await });
}

#[test]
fn a_request_over_udp() {
    run(false, async { request(over_udp().await).await });
}

#[test]
fn datagrams_on_a_network_in_memory() {
    run(true, async { datagrams(in_memory().await).await });
}

#[test]
fn datagrams_over_udp() {
    run(false, async { datagrams(over_udp().await).await });
}

#[test]
fn a_session_on_a_network_in_memory() {
    run(true, async { session(in_memory().await).await });
}

#[test]
fn stop_sending_wakes_an_idle_webtransport_reply_without_a_stream_header() {
    use std::task::{Context, Poll, Wake, Waker};
    use tokio::sync::oneshot;

    // Only the waiter's own notification can advance this test. Other work
    // on either connection cannot cause a speculative poll of the writer.
    struct Signal(Mutex<Option<oneshot::Sender<()>>>);
    impl Wake for Signal {
        fn wake(self: Arc<Self>) {
            let sender = self.0.lock().unwrap().take();
            if let Some(sender) = sender {
                let _ = sender.send(());
            }
        }
    }

    run(true, async {
        let connected = in_memory().await;
        let Connected { client, server, .. } = &connected;
        let http = Http3Client::start(quic_layer(&client.layer));
        let serving = Http3Server::start(quic_layer(&server.layer));
        let (local, remote) = tokio::join!(open_session(&http), accept_session(&serving));
        let mut opened = local
            .session
            .open_bidirectional_with(options(1))
            .await
            .unwrap();
        let mut accepted = remote.session.accept_bidirectional().await.unwrap();
        assert_eq!(accepted.send.id(), opened.receive.id());

        let (sender, mut notified) = oneshot::channel();
        let waker = Waker::from(Arc::new(Signal(Mutex::new(Some(sender)))));
        let mut stopped = pin!(accepted.send.stopped());
        assert!(
            stopped
                .as_mut()
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert!(ends::poll_once(pin!(&mut notified)).await.is_pending());

        let code = StreamErrorCode::new(0xfedc_ba98);
        opened.receive.stop_sending(code).unwrap();
        within("STOP_SENDING wakes the idle reply", notified)
            .await
            .unwrap();
        let Poll::Ready(result) = stopped.poll(&mut Context::from_waker(&waker)) else {
            panic!("the reply was woken without a stop result");
        };
        assert_eq!(result.unwrap(), code);
        close(&http, &server.connection).await;
    });
}

#[test]
fn a_session_ended_before_the_connection() {
    run(true, async {
        session_ended_before_the_connection(in_memory().await).await;
    });
}

#[test]
fn a_session_over_udp() {
    run(false, async { session(over_udp().await).await });
}
