//! Helpers for the tests: driving connections by hand and writing what a
//! peer sends.
#![allow(dead_code, reason = "each test file uses some of the helpers")]
use std::{
    cell::RefCell,
    future::Future,
    ops::Deref,
    pin::Pin,
    rc::Rc,
    task::{Context, Poll, Waker},
};

use hatate_connection::{
    ConnectionDriver, ConnectionHandle, SharedConnectionDriver,
    error::ConnectionEnd,
    test_support::{MemoryLayer, MemorySendStream, memory_layers},
};
use hatate_wire::{Role, error_code::ErrorCode};

/// Polls a future once with a waker that does nothing: the connections
/// are woken by the streams they wait on, and the tests poll again.
pub fn poll_once<F: Future + Unpin>(future: &mut F) -> Poll<F::Output> {
    Pin::new(future).poll(&mut Context::from_waker(Waker::noop()))
}

/// The driver of a connection, shared by the future that drives it and the
/// handle on it.
pub type Shared = Rc<RefCell<ConnectionDriver<MemoryLayer>>>;

/// A connection on one thread: the future that drives it, and a handle on
/// it, which the connection derefs to.
pub struct Connection {
    handle: ConnectionHandle<Shared>,
    driver: SharedConnectionDriver<Shared>,
    end: Option<ConnectionEnd>,
}

impl Connection {
    pub fn new(layer: MemoryLayer, role: Role) -> Self {
        let shared = Rc::new(RefCell::new(ConnectionDriver::new(layer, role)));
        Self {
            handle: ConnectionHandle::new(shared.clone()),
            driver: SharedConnectionDriver::new(shared),
            end: None,
        }
    }

    /// Another handle on the connection.
    pub fn handle(&self) -> ConnectionHandle<Shared> {
        self.handle.clone()
    }
}

/// Completes with how the connection ended, as often as it is polled after
/// that.
impl Future for Connection {
    type Output = ConnectionEnd;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<ConnectionEnd> {
        if let Some(end) = &self.end {
            return Poll::Ready(end.clone());
        }
        let polled = Pin::new(&mut self.driver).poll(cx);
        if let Poll::Ready(end) = &polled {
            self.end = Some(end.clone());
        }
        polled
    }
}

/// A task of a test, which waits for the connections.
pub type Task<'a> = Pin<Box<dyn Future<Output = ()> + 'a>>;

/// Polls the connections and the tasks in turn, until all the tasks are done:
/// they are woken by nothing but this loop. A connection that ended is not
/// polled again.
///
/// # Panics
///
/// When the tasks are not done after many rounds: they wait for what does
/// not come.
pub fn run(connections: &mut [&mut Connection], mut tasks: Vec<Task<'_>>) {
    for _ in 0..300 {
        for connection in connections.iter_mut() {
            let _ = poll_once(*connection);
        }
        tasks.retain_mut(|task| poll_once(task).is_pending());
        if tasks.is_empty() {
            return;
        }
    }
    panic!("{} tasks are stuck", tasks.len());
}

impl Deref for Connection {
    type Target = ConnectionHandle<Shared>;

    fn deref(&self) -> &Self::Target {
        &self.handle
    }
}

/// Polls the connections in turn until nothing changes any more, and says
/// how each of them ended, if it did.
pub fn settle(drivers: &mut [&mut Connection]) -> Vec<Option<ConnectionEnd>> {
    let mut ended = vec![None; drivers.len()];
    for _ in 0..30 {
        for (driver, ended) in drivers.iter_mut().zip(&mut ended) {
            if ended.is_none()
                && let Poll::Ready(end) = poll_once(*driver)
            {
                *ended = Some(end);
            }
        }
    }
    ended
}

/// A connection of an endpoint in `role`, whose peer is played by the
/// test through the other layer, and a handle on its own layer.
pub struct Played {
    pub driver: Connection,
    /// How the connection ended, once it did.
    pub end: Option<ConnectionEnd>,
    /// The layer of the connection, to see how the connection closed.
    pub observer: MemoryLayer,
    /// The layer of the peer.
    pub peer: MemoryLayer,
}

pub fn played(role: Role) -> Played {
    let (client, server) = memory_layers();
    let (own, peer) = match role {
        Role::Client => (client, server),
        Role::Server => (server, client),
    };
    Played {
        driver: Connection::new(own.clone(), role),
        end: None,
        observer: own,
        peer,
    }
}

impl Played {
    /// Polls the connection until nothing changes any more: whether it
    /// ended. A connection that ended is not polled again.
    pub fn settle(&mut self) -> bool {
        if self.end.is_none() {
            self.end = settle(&mut [&mut self.driver]).remove(0);
        }
        self.end.is_some()
    }

    /// The code the connection closed its layer with, if it did.
    pub fn closed_with(&self) -> Option<ErrorCode> {
        self.observer.closed().map(|(by_this_end, code)| {
            assert!(by_this_end, "the connection closed it, not the peer");
            code
        })
    }

    /// Opens a stream as the peer, with `bytes` written to it.
    pub fn peer_stream(&self, bytes: &[u8]) -> MemorySendStream {
        let stream = self.peer.open_unidirectional();
        stream.write(bytes);
        stream
    }
}

/// The start of a control stream of the peer: its type and an empty
/// SETTINGS frame.
pub const CONTROL_WITH_SETTINGS: [u8; 3] = [0x00, 0x04, 0x00];

/// A field section of the fields given, in order.
pub fn fields(list: &[(&'static str, &'static str)]) -> iku_semantics::field::FieldSection {
    use iku_semantics::field::{FieldName, FieldSection, FieldValue};
    let mut section = FieldSection::new();
    for &(name, value) in list {
        section.append(
            FieldName::from_static(name).unwrap(),
            FieldValue::from_static(value).unwrap(),
        );
    }
    section
}

/// The head of a request for `https://example.com{path}` with `method`.
pub fn request(
    method: iku_semantics::method::Method,
    path: &'static str,
    list: &[(&'static str, &'static str)],
) -> iku_semantics::head::RequestHead {
    use iku_semantics::{
        head::RequestHead,
        target::{RequestTarget, TargetUri},
    };
    use iku_uri::{Authority, PathAndQuery, Scheme};
    let target = TargetUri::new(
        Scheme::from_static("https").unwrap(),
        Some(Authority::new(b"example.com").unwrap()),
        PathAndQuery::from_static(path).unwrap(),
    )
    .unwrap();
    RequestHead::new(method, RequestTarget::Uri(target), None, fields(list)).unwrap()
}

/// The head of a response with `status`.
pub fn response(
    status: u16,
    list: &[(&'static str, &'static str)],
) -> iku_semantics::head::ResponseHead {
    iku_semantics::head::ResponseHead::new(
        iku_semantics::status::StatusCode::new(status).unwrap(),
        fields(list),
    )
}

/// A future that is pending once, which lets the other tasks and the
/// connections run: the loop of `run` polls it again.
pub async fn yield_now() {
    let mut yielded = false;
    std::future::poll_fn(|_| {
        if std::mem::replace(&mut yielded, true) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}
