//! The connection is `Send` when the layer, its streams and the futures of its
//! methods are, as those of the in-memory layer are, and so are the handles on
//! it when the host shares it with a mutex, and the two ends of a request
//! stream they give.
mod common;

use std::{
    future::Future,
    num::NonZeroUsize,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Waker},
};

use bytes::{Buf as _, Bytes};
use common::{request_headers, response_headers};
use hatate_connection::{
    ConnectionConfig, ConnectionDriver, ConnectionHandle, Data, DynamicTablePolicy, Headers,
    InsertCandidate, LayerChoices, QpackConfig, RequestStreamFrame, RequestStreamReader,
    RequestStreamWriter, SharedConnectionDriver,
    quic::BidirectionalStream,
    test_support::{MemoryLayer, memory_layers},
};
use hatate_wire::Role;
use iku_semantics::method::Method;
use nitori_io::ReadChunkHostExt as _;
use sakuya_var_int::VarInt;

fn assert_send<T: Send>(_: &T) {}

type Shared = Arc<Mutex<ConnectionDriver<LayerChoices<MemoryLayer>>>>;
type Reader = RequestStreamReader<Shared>;
type Writer = RequestStreamWriter<Shared>;

#[derive(Clone, Default)]
struct CustomSendPolicy {
    seen: usize,
}

impl DynamicTablePolicy for CustomSendPolicy {
    fn should_insert(&mut self, _candidate: InsertCandidate<'_>) -> bool {
        self.seen += 1;
        self.seen >= 2
    }
}

type CustomShared = Arc<Mutex<ConnectionDriver<LayerChoices<MemoryLayer, CustomSendPolicy>>>>;
type CustomReader = RequestStreamReader<CustomShared>;
type CustomWriter = RequestStreamWriter<CustomShared>;

#[test]
fn the_driver_of_a_connection_is_send() {
    let (_, server) = memory_layers();
    let mut driver = ConnectionDriver::<LayerChoices<MemoryLayer>>::new(server, Role::Server);
    assert_send(&driver);
    // Also once its calls have started, which hold the streams.
    let _ = Pin::new(&mut driver).poll(&mut Context::from_waker(Waker::noop()));
    assert_send(&driver);
}

#[test]
fn what_a_handle_gives_is_send_when_the_connection_is_shared_with_a_mutex() {
    let (_, server) = memory_layers();
    let shared: Shared = Arc::new(Mutex::new(ConnectionDriver::new(server, Role::Server)));
    let driver = SharedConnectionDriver::new(shared.clone());
    assert_send(&driver);
    let handle = ConnectionHandle::new(shared);
    assert_send(&handle);
    assert_send(&handle.accept_request());
    assert_send(&handle.open_request());

    // The ends of a stream, and what they do.
    fn takes_ends(stream: BidirectionalStream<Reader, Writer>) {
        let BidirectionalStream {
            receive: mut reader,
            send: mut writer,
        } = stream;
        assert_send(&reader);
        assert_send(&writer);
        assert_send(&reader.next_frame());
        let headers: Headers = request_headers(Method::GET, "/", &[]);
        assert_send(&writer.write_headers(&headers));
        assert_send(&writer.write_data(Bytes::from_static(b"payload")));
    }
    let _ = takes_ends;
}

/// Polls `task` and the driver of the connection on this thread until the
/// task is done, parking between polls: the other thread wakes this one.
fn block_on<T>(driver: &mut SharedConnectionDriver<Shared>, task: impl Future<Output = T>) -> T {
    use std::{
        pin::pin,
        sync::Arc,
        task::{Poll, Wake},
        time::Duration,
    };
    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut task = pin!(task);
    let mut driver_done = false;
    loop {
        if !driver_done && Pin::new(&mut *driver).poll(&mut cx).is_ready() {
            driver_done = true;
        }
        if let Poll::Ready(output) = task.as_mut().poll(&mut cx) {
            return output;
        }
        std::thread::park_timeout(Duration::from_millis(10));
    }
}

async fn read_to_end(reader: &mut Reader) -> (Vec<Headers>, Vec<u8>) {
    let mut heads = Vec::new();
    let mut content = Vec::new();
    while let Some(frame) = reader.next_frame().await.unwrap() {
        match frame {
            RequestStreamFrame::Headers(headers) => heads.push(headers),
            RequestStreamFrame::Data(Data(mut payload)) => {
                while let Some(segment) = payload
                    .read_chunk_unpin(NonZeroUsize::new(16).unwrap())
                    .await
                    .unwrap()
                {
                    let mut chunk = segment.chunk;
                    content.extend(chunk.copy_to_bytes(chunk.remaining()));
                }
            }
            _ => unreachable!("a frame of a message is HEADERS or DATA"),
        }
    }
    (heads, content)
}

#[test]
fn a_client_and_a_server_on_two_threads_exchange_a_request_and_a_response() {
    let (client_layer, server_layer) = memory_layers();
    let (done, client_done) = std::sync::mpsc::channel::<()>();
    let server = std::thread::spawn(move || {
        let shared: Shared = Arc::new(Mutex::new(ConnectionDriver::new(
            server_layer,
            Role::Server,
        )));
        let mut driver = SharedConnectionDriver::new(shared.clone());
        let handle = ConnectionHandle::new(shared);
        let answered = block_on(&mut driver, async {
            let BidirectionalStream {
                receive: mut reader,
                send: mut writer,
            } = handle.accept_request().await.unwrap();
            let (heads, content) = read_to_end(&mut reader).await;
            writer
                .write_headers(&response_headers(200, &[]))
                .await
                .unwrap();
            writer
                .write_data(Bytes::from_static(b"world"))
                .await
                .unwrap();
            writer.finish().unwrap();
            (heads, content)
        });
        // The connection is not dropped, which ends it, before the client
        // read the response.
        client_done.recv().unwrap();
        answered
    });
    let shared: Shared = Arc::new(Mutex::new(ConnectionDriver::new(
        client_layer,
        Role::Client,
    )));
    let mut driver = SharedConnectionDriver::new(shared.clone());
    let handle = ConnectionHandle::new(shared);
    let answer = block_on(&mut driver, async {
        let BidirectionalStream {
            receive: mut reader,
            send: mut writer,
        } = handle.open_request().await.unwrap();
        writer
            .write_headers(&request_headers(Method::POST, "/", &[]))
            .await
            .unwrap();
        writer
            .write_data(Bytes::from_static(b"hello"))
            .await
            .unwrap();
        writer.finish().unwrap();
        read_to_end(&mut reader).await
    });
    done.send(()).unwrap();
    let (heads, content) = server.join().unwrap();
    let [request] = &heads[..] else {
        panic!("one head: {heads:?}");
    };
    assert_eq!(common::request_of(request.clone()).method(), &Method::POST);
    assert_eq!(content, b"hello");
    let (heads, content) = answer;
    let [response] = &heads[..] else {
        panic!("one head: {heads:?}");
    };
    assert_eq!(common::status_of(response.clone()), 200);
    assert_eq!(content, b"world");
}

#[test]
fn connection_with_config_and_custom_send_policy_is_send() {
    let (_, server) = memory_layers();
    let config: ConnectionConfig<LayerChoices<MemoryLayer, CustomSendPolicy>> = ConnectionConfig {
        qpack: QpackConfig {
            encoder_table_capacity: VarInt::from_u32(1024),
            encoder_policy: CustomSendPolicy::default(),
        },
    };
    let mut driver = ConnectionDriver::with_config(server, Role::Server, config.clone());
    assert_send(&driver);
    let _ = Pin::new(&mut driver).poll(&mut Context::from_waker(Waker::noop()));
    assert_send(&driver);

    let (_, server2) = memory_layers();
    let shared: CustomShared = Arc::new(Mutex::new(ConnectionDriver::with_config(
        server2,
        Role::Server,
        config,
    )));
    let shared_driver = SharedConnectionDriver::new(shared.clone());
    assert_send(&shared_driver);
    let handle = ConnectionHandle::new(shared);
    assert_send(&handle);
    assert_send(&handle.accept_request());
    assert_send(&handle.open_request());

    fn takes_custom_ends(stream: BidirectionalStream<CustomReader, CustomWriter>) {
        let BidirectionalStream {
            receive: mut reader,
            send: mut writer,
        } = stream;
        assert_send(&reader);
        assert_send(&writer);
        assert_send(&reader.next_frame());
        let headers: Headers = request_headers(Method::GET, "/", &[]);
        assert_send(&writer.write_headers(&headers));
        assert_send(&writer.write_data(Bytes::from_static(b"payload")));
    }
    let _ = takes_custom_ends;
}
