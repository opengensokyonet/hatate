//! The connection is `Send` when the layer, its streams and the futures of its
//! methods are, as those of the in-memory layer are, and so are the handles on
//! it when the host shares it with a mutex, and the two ends of a request
//! stream they give.
mod common;

use nitori_codec::EncodeInto as _;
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
    Client, ConnectionConfig, ConnectionCore, ConnectionDriver, ConnectionHandle, Data,
    DynamicTablePolicy, Headers, HeadersFrame, InsertCandidate, LayerChoices, QpackConfig,
    ReceiveEnd, RequestStreamFrame, RequestStreamRole, SendEnd, Server,
    quic::BidirectionalStream,
    test_support::{MemoryLayer, memory_layers},
};
use hatate_wire::Role;
use iku_semantics::method::Method;
use nitori_bytes::AsBuf;
use nitori_io::{ReadChunkExt as _, ReadChunkHostExt as _, adapters::UnitWriteBuffer, prelude::*};
use sakuya_var_int::VarInt;

fn assert_send<T: Send>(_: &T) {}

type Shared = Arc<Mutex<ConnectionCore<LayerChoices<MemoryLayer>>>>;
type Reader<R> = ReceiveEnd<Shared, R>;
type Writer<R> = SendEnd<Shared, R>;

#[derive(Clone, Default)]
struct CustomSendPolicy {
    seen: usize,
}

impl DynamicTablePolicy for CustomSendPolicy {
    fn should_insert<N: AsBuf + ?Sized, V: AsBuf + ?Sized>(
        &mut self,
        _candidate: InsertCandidate<'_, N, V>,
    ) -> bool {
        self.seen += 1;
        self.seen >= 2
    }
}

type CustomShared = Arc<Mutex<ConnectionCore<LayerChoices<MemoryLayer, CustomSendPolicy>>>>;
type CustomReader<R> = ReceiveEnd<CustomShared, R>;
type CustomWriter<R> = SendEnd<CustomShared, R>;

#[test]
fn the_driver_of_a_connection_is_send() {
    let (_, server) = memory_layers();
    let mut driver =
        hatate_connection::ConnectionDriver::new(nitori_sync::Exclusive::new(ConnectionCore::<
            LayerChoices<MemoryLayer>,
        >::new(
            server,
            Role::Server,
        )))
        .unwrap();
    assert_send(&driver);
    // Also once its calls have started, which hold the streams.
    let _ = Pin::new(&mut driver).poll(&mut Context::from_waker(Waker::noop()));
    assert_send(&driver);
}

#[test]
fn what_a_handle_gives_is_send_when_the_connection_is_shared_with_a_mutex() {
    let (_, server) = memory_layers();
    let shared: Shared = Arc::new(Mutex::new(ConnectionCore::new(server, Role::Server)));
    let driver = ConnectionDriver::new(shared.clone()).unwrap();
    assert_send(&driver);
    let handle = ConnectionHandle::new(shared).unwrap();
    assert_send(&handle);
    assert_send(&handle.accept_request());
    assert_send(&handle.open_request());

    // The ends of a stream, and what they do.
    fn takes_ends<R: RequestStreamRole>(stream: BidirectionalStream<Reader<R>, Writer<R>>) {
        let BidirectionalStream {
            receive: mut reader,
            send: mut writer,
        } = stream;
        assert_send(&reader);
        assert_send(&writer);
        assert_send(
            &reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        );
        let headers: Headers = request_headers(Method::GET, "/", &[]);
        assert_send(
            &HeadersFrame(&headers).encode_into(writer.part_mut::<hatate_connection::Http>()),
        );
        assert_send(
            &Data(nitori_call::DirectAccess(Bytes::from_static(b"payload")))
                .encode_into(writer.part_mut::<hatate_connection::Http>()),
        );
        assert_send(
            &Data(Bytes::from_static(b"payload"))
                .encode_into(writer.part_mut::<hatate_connection::Http>()),
        );
        assert_send(&Data(*b"abc").encode_into(writer.part_mut::<hatate_connection::Http>()));
        assert_send(
            &Data(nitori_call::DirectAccess(
                sakuya_var_int::VarInt::new(42).unwrap(),
            ))
            .encode_into(writer.part_mut::<hatate_connection::Http>()),
        );
        let mut source = nitori_call::DirectAccess(Bytes::from_static(b"payload"));
        assert_send(
            &Data(nitori_codec::payload::Chunks {
                source: &mut source,
                chunk_maximum: core::num::NonZeroUsize::MIN,
            })
            .encode_into(writer.part_mut::<hatate_connection::Http>()),
        );
    }
    let _ = (takes_ends::<Client>, takes_ends::<Server>);

    // The reader of the data stream, the buffer of DATA frames, and what
    // they do.
    fn takes_data_stream_ends<R: RequestStreamRole>(
        stream: BidirectionalStream<Reader<R>, Writer<R>>,
    ) {
        let BidirectionalStream {
            receive: reader,
            send: mut writer,
        } = stream;
        let mut reader = reader.into_only();
        assert_send(&reader.next_frame::<Headers>());
        if let Ok(mut data) = reader.into_data_stream().map(Box::pin) {
            assert_send(&*data);
            assert_send(&data.as_mut().read_chunk(NonZeroUsize::new(16).unwrap()));
        }
        let mut buffer = Box::pin(
            UnitWriteBuffer::new(
                writer
                    .part_mut::<hatate_connection::Http>()
                    .data_frame_writer(),
                [0u8; 16],
            )
            .unwrap(),
        );
        assert_send(&*buffer);
        assert_send(&buffer.as_mut().write_all(&b"payload"[..], ()));
        assert_send(&buffer.as_mut().flush());
    }
    let _ = (
        takes_data_stream_ends::<Client>,
        takes_data_stream_ends::<Server>,
    );
}

/// Polls `task` and the driver of the connection on this thread until the
/// task is done, parking between polls: the other thread wakes this one.
fn block_on<T>(driver: &mut ConnectionDriver<Shared>, task: impl Future<Output = T>) -> T {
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

async fn read_to_end<R: RequestStreamRole>(reader: &mut Reader<R>) -> (Vec<Headers>, Vec<u8>) {
    let mut heads = Vec::new();
    let mut content = Vec::new();
    while let Some(frame) = reader
        .part_mut::<hatate_connection::Http>()
        .next_frame::<Headers>()
        .await
        .unwrap()
    {
        match frame {
            RequestStreamFrame::Headers(Ok(headers)) => heads.push(headers),
            RequestStreamFrame::Data(mut payload) => {
                while let Some(segment) = payload
                    .read_chunk(NonZeroUsize::new(16).unwrap())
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
        let shared: Shared = Arc::new(Mutex::new(ConnectionCore::new(server_layer, Role::Server)));
        let mut driver = ConnectionDriver::new(shared.clone()).unwrap();
        let handle = ConnectionHandle::new(shared).unwrap();
        let answered = block_on(&mut driver, async {
            let BidirectionalStream {
                receive: mut reader,
                send: mut writer,
            } = handle.accept_request().await.unwrap();
            let (heads, content) = read_to_end(&mut reader).await;
            HeadersFrame(&response_headers(200, &[]))
                .encode_into(writer.part_mut::<hatate_connection::Http>())
                .await
                .unwrap();
            Data(nitori_call::DirectAccess(Bytes::from_static(b"world")))
                .encode_into(writer.part_mut::<hatate_connection::Http>())
                .await
                .unwrap();
            writer
                .take::<hatate_connection::Http>()
                .value
                .finish()
                .unwrap();
            (heads, content)
        });
        // The connection is not dropped, which ends it, before the client
        // read the response.
        client_done.recv().unwrap();
        answered
    });
    let shared: Shared = Arc::new(Mutex::new(ConnectionCore::new(client_layer, Role::Client)));
    let mut driver = ConnectionDriver::new(shared.clone()).unwrap();
    let handle = ConnectionHandle::new(shared).unwrap();
    let answer = block_on(&mut driver, async {
        let BidirectionalStream {
            receive: mut reader,
            send: mut writer,
        } = handle.open_request().await.unwrap();
        HeadersFrame(&request_headers(Method::POST, "/", &[]))
            .encode_into(writer.part_mut::<hatate_connection::Http>())
            .await
            .unwrap();
        Data(nitori_call::DirectAccess(Bytes::from_static(b"hello")))
            .encode_into(writer.part_mut::<hatate_connection::Http>())
            .await
            .unwrap();
        writer
            .take::<hatate_connection::Http>()
            .value
            .finish()
            .unwrap();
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
            decoder_origins: (),
        },
        reserved_values: Default::default(),
    };
    let mut driver =
        hatate_connection::ConnectionDriver::new(nitori_sync::Exclusive::new(ConnectionCore::<
            LayerChoices<MemoryLayer, CustomSendPolicy>,
        >::with_config(
            server,
            Role::Server,
            config.clone(),
        )))
        .unwrap();
    assert_send(&driver);
    let _ = Pin::new(&mut driver).poll(&mut Context::from_waker(Waker::noop()));
    assert_send(&driver);

    let (_, server2) = memory_layers();
    let shared: CustomShared = Arc::new(Mutex::new(ConnectionCore::with_config(
        server2,
        Role::Server,
        config,
    )));
    let shared_driver = ConnectionDriver::new(shared.clone()).unwrap();
    assert_send(&shared_driver);
    let handle = ConnectionHandle::new(shared).unwrap();
    assert_send(&handle);
    assert_send(&handle.accept_request());
    assert_send(&handle.open_request());

    fn takes_custom_ends<R: RequestStreamRole>(
        stream: BidirectionalStream<CustomReader<R>, CustomWriter<R>>,
    ) {
        let BidirectionalStream {
            receive: mut reader,
            send: mut writer,
        } = stream;
        assert_send(&reader);
        assert_send(&writer);
        assert_send(
            &reader
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>(),
        );
        let headers: Headers = request_headers(Method::GET, "/", &[]);
        assert_send(
            &HeadersFrame(&headers).encode_into(writer.part_mut::<hatate_connection::Http>()),
        );
        assert_send(
            &Data(nitori_call::DirectAccess(Bytes::from_static(b"payload")))
                .encode_into(writer.part_mut::<hatate_connection::Http>()),
        );
        assert_send(
            &Data(Bytes::from_static(b"payload"))
                .encode_into(writer.part_mut::<hatate_connection::Http>()),
        );
        assert_send(&Data(*b"abc").encode_into(writer.part_mut::<hatate_connection::Http>()));
        assert_send(
            &Data(nitori_call::DirectAccess(
                sakuya_var_int::VarInt::new(42).unwrap(),
            ))
            .encode_into(writer.part_mut::<hatate_connection::Http>()),
        );
        let mut source = nitori_call::DirectAccess(Bytes::from_static(b"payload"));
        assert_send(
            &Data(nitori_codec::payload::Chunks {
                source: &mut source,
                chunk_maximum: core::num::NonZeroUsize::MIN,
            })
            .encode_into(writer.part_mut::<hatate_connection::Http>()),
        );
    }
    let _ = (takes_custom_ends::<Client>, takes_custom_ends::<Server>);
}
