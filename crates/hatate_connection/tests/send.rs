//! The connection is `Send` when the layer and its streams are, and so are
//! the handles on it when the host shares it with a mutex.
mod common;

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Waker},
};

use common::request;
use hatate_connection::{
    BodyReader, BodyWriter, ConnectionDriver, ConnectionHandle, ReceivedRequest, ResponseSender,
    SentRequest, SharedConnectionDriver,
    test_support::{MemoryLayer, memory_layers},
};
use hatate_wire::Role;
use iku_semantics::{head::RequestHead, method::Method};

fn assert_send<T: Send>(_: &T) {}

type Shared = Arc<Mutex<ConnectionDriver<MemoryLayer>>>;

#[test]
fn the_driver_of_a_connection_is_send() {
    let (_, server) = memory_layers();
    let mut driver = ConnectionDriver::new(server, Role::Server);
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
    let head: RequestHead = request(Method::GET, "/", &[]);
    assert_send(&handle.send_request(head));

    fn takes_parts(request: ReceivedRequest<Shared>) {
        assert_send(&request);
        let ReceivedRequest { body, response, .. } = request;
        assert_send(&body);
        assert_send(&response);
    }
    fn takes_readers(_: &BodyReader<Shared>, _: &BodyWriter<Shared>, _: &ResponseSender<Shared>) {}
    fn takes_sent(sent: SentRequest<Shared>) {
        assert_send(&sent);
        let SentRequest { response, .. } = sent;
        assert_send(&response.receive());
    }
    let _ = (takes_parts, takes_readers, takes_sent);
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

async fn read_to_end(body: &mut BodyReader<Shared>) -> Vec<u8> {
    use bytes::Buf as _;
    let mut content = Vec::new();
    while let Some(mut chunk) = body
        .read_chunk(std::num::NonZeroUsize::new(16).unwrap())
        .await
        .unwrap()
    {
        while chunk.has_remaining() {
            let part = chunk.chunk().to_vec();
            chunk.advance(part.len());
            content.extend(part);
        }
    }
    content
}

#[test]
fn a_client_and_a_server_on_two_threads_exchange_a_request_and_a_response() {
    use bytes::Bytes;
    use common::response;
    use hatate_connection::FinalResponseHead;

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
            let ReceivedRequest {
                head,
                mut body,
                response: sender,
                ..
            } = handle.accept_request().await.unwrap();
            let content = read_to_end(&mut body).await;
            let head_of_response = FinalResponseHead::try_from(response(200, &[])).unwrap();
            let mut writer = sender.send(head_of_response).await.unwrap();
            writer
                .send_data(Bytes::from_static(b"world"))
                .await
                .unwrap();
            writer.finish(None).await.unwrap();
            (head.method().clone(), content)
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
        let mut sent = handle
            .send_request(request(Method::POST, "/", &[]))
            .await
            .unwrap();
        sent.body
            .send_data(Bytes::from_static(b"hello"))
            .await
            .unwrap();
        sent.body.finish(None).await.unwrap();
        let mut received = sent.response.receive().await.unwrap();
        (
            received.head.status(),
            read_to_end(&mut received.body).await,
        )
    });
    done.send(()).unwrap();
    let (method, content) = server.join().unwrap();
    assert_eq!(method, Method::POST);
    assert_eq!(content, b"hello");
    assert_eq!(answer.0.get(), 200);
    assert_eq!(answer.1, b"world");
}
