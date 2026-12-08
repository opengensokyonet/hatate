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
