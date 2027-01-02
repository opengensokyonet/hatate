//! The application of a WebTransport session, which does what its script says.
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, VecDeque},
    future::poll_fn,
    num::NonZeroUsize,
    rc::Rc,
    task::{Poll, Waker},
};

use bytes::Buf;
use hatate_connection::{
    Client, ConnectionHandle, HeadersFrame, PseudoHeaders, RequestStreamFrame, RequestStreamRole,
    Server, quic::BidirectionalStream,
};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{
    Handshake, NextEventError, ReadCapsuleValueError, ReadResponseError, ResponseError,
    ResponseHeaders, RunningSession, Session, SessionEvent, SessionReader, SessionWriter,
    SharedSession, StreamError,
};
use hatate_wire::error_code::ErrorCode;
use iku_pseudo_headers_extended_connect::ExtendedConnect;
use iku_semantics::{
    field::{FieldIndexing, FieldSection, WithIndexing},
    status::StatusCode,
    token::Token,
};
use iku_uri::{Authority, PathAndQuery, Scheme};
use iku_web_transport::{ApplicationErrorMessage, CloseSession};
use nitori_codec::EncodeInto as _;
use nitori_hetero::sum::Sum2;
use nitori_io::ReadChunkHostExt as _;

use crate::{
    Connection,
    hostile::{Spawner, dropped},
    model::{self, End, Event, Fault},
};

/// How the application is done with the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Rejected,
    /// The response could not be read, or had a field it must not have.
    NoResponse,
    Closed,
    Malformed(Fault),
    ReadFailed,
    /// The application ended the session.
    Local,
}

/// How the reading of a data stream ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    Finished,
    Reset(ErrorCode),
    /// With the session.
    Gone,
}

/// What the application got of a data stream.
#[derive(Default, Debug)]
pub struct Got {
    pub octets: u64,
    pub end: Option<Ended>,
}

/// The responses that the application writes when it is told to.
#[derive(Default)]
pub struct Responses {
    queue: VecDeque<u16>,
    closed: bool,
    waker: Option<Waker>,
}

pub enum Writer {
    Server(
        SessionWriter<
            Connection,
            Server,
            hatate_connection_web_transport::LocalSession<Connection, Server>,
        >,
    ),
    Client(
        SessionWriter<
            Connection,
            Client,
            hatate_connection_web_transport::LocalSession<Connection, Client>,
        >,
    ),
}

/// What the application and the target share.
pub struct Common {
    pub spawner: Spawner,
    pub script: RefCell<VecDeque<u8>>,
    /// The payloads of the DATA frames on the CONNECT stream, and its end.
    pub content: RefCell<Vec<u8>>,
    pub end: Cell<Option<End>>,
    pub responses: RefCell<Responses>,
    pub events: RefCell<Vec<Event>>,
    pub outcome: Cell<Option<Outcome>>,
    /// The application dropped the session reader, leaving the driver to skip
    /// further capsules.
    pub reader_dropped: Cell<bool>,
    /// The driver of the session runs.
    pub driving: Cell<bool>,
    /// The application closed or finished the session.
    pub closed: Cell<bool>,
    pub writer: RefCell<Option<Writer>>,
    /// The session, once it is declared.
    pub session: RefCell<Option<SharedSession<Connection>>>,
    pub streams: RefCell<BTreeMap<u64, Got>>,
    /// The streams on which the peer writes anything at all.
    pub arbitrary: RefCell<Vec<u64>>,
}

impl Common {
    fn script(&self) -> u8 {
        self.script.borrow_mut().pop_front().unwrap_or(0)
    }

    fn is_arbitrary(&self, stream: u64) -> bool {
        self.arbitrary.borrow().contains(&stream)
    }

    pub fn respond(&self, status: Option<u16>) {
        let waker = {
            let mut responses = self.responses.borrow_mut();
            match status {
                Some(status) => responses.queue.push_back(status),
                None => responses.closed = true,
            }
            responses.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    async fn response(&self) -> Option<u16> {
        poll_fn(|cx| {
            let mut responses = self.responses.borrow_mut();
            match responses.queue.pop_front() {
                Some(status) => Poll::Ready(Some(status)),
                None if responses.closed => Poll::Ready(None),
                None => {
                    responses.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
        .await
    }
}

/// The octet of a data stream at `position`, after its header.
pub fn content(position: u64) -> u8 {
    (position % 251) as u8
}

fn allow<T>(value: T) -> WithIndexing<T> {
    WithIndexing {
        value,
        indexing: FieldIndexing::Allow,
    }
}

pub async fn server(handle: ConnectionHandle<Connection>, common: Rc<Common>) {
    let Ok(BidirectionalStream { mut receive, send }) = handle.accept_request().await else {
        return;
    };
    if common.is_arbitrary(receive.id().get().get()) {
        return;
    }
    let head = receive
        .part_mut::<hatate_connection::Http>()
        .next_frame::<Headers>()
        .await;
    let Ok(Some(RequestStreamFrame::Headers(_))) = head else {
        return;
    };
    let session = Session::declare(BidirectionalStream { receive, send });
    let mut session = session.expect("a request for a session");
    accept(session.share(), &common);
    loop {
        let Some(status) = common.response().await else {
            return;
        };
        let head = Headers {
            pseudo: PseudoHeaders::Response(allow(StatusCode::new(status).unwrap())),
            fields: FieldSection::new(),
        };
        session = match session.write_response(head).await {
            Ok(Handshake::Informational(next)) => next,
            Ok(outcome) => return settled(outcome, common, Writer::Server).await,
            Err(ResponseError::Retry { session, .. }) if status == 204 => session,
            Err(error) => panic!("{error:?}"),
        };
    }
}

pub async fn client(handle: ConnectionHandle<Connection>, common: Rc<Common>) {
    let head = Headers {
        pseudo: PseudoHeaders::Request(Sum2::V1(ExtendedConnect {
            method_indexing: FieldIndexing::Allow,
            protocol: allow(Token::from_static("webtransport-h3").unwrap()),
            scheme: allow(Scheme::HTTPS),
            authority: Some(allow(Authority::new(b"a").unwrap())),
            path: allow(PathAndQuery::ROOT),
        })),
        fields: FieldSection::new(),
    };
    let mut request = handle.open_request().await.expect("the connection is open");
    HeadersFrame(head)
        .encode_into(request.send.part_mut::<hatate_connection::Http>())
        .await
        .expect("a valid head");
    let mut session = Session::declare(request).expect("a request for a session");
    accept(session.share(), &common);
    loop {
        match session.read_response::<ResponseHeaders>().await {
            Ok(response) => match response.handshake {
                Handshake::Informational(next) => session = next,
                outcome => return settled(outcome, common, Writer::Client).await,
            },
            Err(
                ResponseError::FinishOnly { .. }
                | ResponseError::Terminated {
                    source:
                        ReadResponseError::Read { .. } | ReadResponseError::ForbiddenField { .. },
                },
            ) => {
                common.outcome.set(Some(Outcome::NoResponse));
                return;
            }
            Err(error) => panic!("{error:?}"),
        }
    }
}

/// The handshake is over.
async fn settled<R: RequestStreamRole>(
    outcome: Handshake<Connection, R>,
    common: Rc<Common>,
    writer: fn(
        SessionWriter<Connection, R, hatate_connection_web_transport::LocalSession<Connection, R>>,
    ) -> Writer,
) {
    let Handshake::Established(session) = outcome else {
        let Handshake::Rejected { status, session } = outcome else {
            unreachable!("final response")
        };
        if matches!(status.get(), 204..=206) {
            let _ = session.abort(ErrorCode::H3_MESSAGE_ERROR);
        }
        common.outcome.set(Some(Outcome::Rejected));
        return;
    };
    let RunningSession {
        session: _,
        driver,
        reader,
        writer: end,
    } = session.run_local();
    *common.writer.borrow_mut() = Some(writer(end));
    common.driving.set(true);
    let shared = common.clone();
    common.spawner.spawn(async move {
        driver.await;
        shared.driving.set(false);
    });
    if let Some(outcome) = read_capsules(reader, &common).await {
        common.outcome.set(Some(outcome));
    }
}

async fn read_capsules<R: RequestStreamRole>(
    mut reader: SessionReader<
        Connection,
        R,
        hatate_connection_web_transport::LocalSession<Connection, R>,
    >,
    common: &Common,
) -> Option<Outcome> {
    let mut capsules = 0;
    loop {
        let step = common.script();
        let event = if step & 1 == 0 {
            reader.next_event().await
        } else {
            // A wait that is dropped loses nothing.
            let Some(event) = dropped(reader.next_event(), (step >> 1 & 3) + 1).await else {
                continue;
            };
            event
        };
        let mut capsule = match event {
            Ok(SessionEvent::UninterpretedCapsuleReceived(capsule)) => capsule,
            Ok(SessionEvent::DrainRequested(_)) => {
                common.events.borrow_mut().push(Event::Drain);
                continue;
            }
            Ok(SessionEvent::Closed(close)) => {
                common.events.borrow_mut().push(Event::Closed {
                    code: close.application_error_code(),
                    message: close.application_error_message().to_owned(),
                });
                return Some(Outcome::Closed);
            }
            Err(error) => {
                return Some(match error {
                    NextEventError::Inactive { .. } => Outcome::Local,
                    NextEventError::Read { .. } => Outcome::ReadFailed,
                    error => Outcome::Malformed(match error {
                        NextEventError::Truncated => Fault::Truncated,
                        NextEventError::CloseSessionTooShort => Fault::CloseTooShort,
                        NextEventError::CloseMessageTooLong { .. } => Fault::MessageTooLong,
                        NextEventError::CloseMessageNotUtf8 { .. } => Fault::MessageNotUtf8,
                        NextEventError::DrainSessionNotEmpty => Fault::DrainNotEmpty,
                        NextEventError::MaxStreamDataProhibited => Fault::MaxStreamData,
                        NextEventError::StreamDataBlockedProhibited => Fault::StreamDataBlocked,
                        error => panic!("{error:?}"),
                    }),
                });
            }
        };
        common.events.borrow_mut().push(Event::Capsule {
            capsule_type: capsule.header.capsule_type().get().get(),
            length: capsule.header.length().get(),
        });
        let reading = model::read(&common.content.borrow(), common.end.get());
        let start = reading.values[capsules];
        capsules += 1;
        // Some of the value, with waits that are dropped, which lose nothing.
        let mut taken = 0;
        let mut left = usize::from(common.script());
        let mut polls = common.script() & 3;
        let mut over = false;
        while let Some(most) = NonZeroUsize::new(left) {
            let read = capsule.payload.read_chunk_unpin(most);
            let read = if polls == 0 {
                read.await
            } else {
                let read = dropped(read, polls).await;
                polls -= 1;
                match read {
                    Some(read) => read,
                    None => continue,
                }
            };
            match read {
                Ok(Some(segment)) => {
                    let mut chunk = segment.chunk;
                    let octets = chunk.copy_to_bytes(chunk.remaining());
                    let position = start + taken;
                    assert_eq!(
                        octets,
                        common.content.borrow()[position..position + octets.len()]
                    );
                    taken += octets.len();
                    left -= octets.len();
                }
                Ok(None) => {
                    assert_eq!(taken as u64, capsule.header.length().get());
                    break;
                }
                // The reader is told why.
                Err(ReadCapsuleValueError::Terminated { .. }) => {
                    over = true;
                    break;
                }
                Err(ReadCapsuleValueError::Read { .. }) => return Some(Outcome::ReadFailed),
            }
        }
        if common.script() & 7 == 7 && !over {
            drop(capsule);
            common.reader_dropped.set(true);
            return None;
        }
        drop(capsule);
    }
}

/// Accepts data streams of the session, and reads each to its end.
fn accept(session: SharedSession<Connection>, common: &Rc<Common>) {
    *common.session.borrow_mut() = Some(session.clone());
    let (streams, shared) = (session.clone(), common.clone());
    common.spawner.spawn(async move {
        while let Ok(stream) = streams.accept_unidirectional().await {
            shared.spawner.spawn(read_stream(stream, shared.clone()));
        }
    });
    let shared = common.clone();
    common.spawner.spawn(async move {
        while let Ok(stream) = session.accept_bidirectional().await {
            let reading = read_stream(stream.receive, shared.clone());
            shared.spawner.spawn(async move {
                reading.await;
                drop(stream.send);
            });
        }
    });
}

/// Opens a data stream, and reads it to its end.
pub async fn open(common: Rc<Common>) {
    let session = common.session.borrow().clone();
    let session = session.expect("the session is declared");
    if let Ok(stream) = session.open_bidirectional().await {
        read_stream(stream.receive, common).await;
        drop(stream.send);
    }
}

async fn read_stream(
    mut stream: hatate_connection_web_transport::Receive<Connection>,
    common: Rc<Common>,
) {
    let id = stream.id().get().get();
    let previous = common.streams.borrow_mut().insert(id, Got::default());
    assert!(previous.is_none(), "the stream was given twice");
    let arbitrary = common.is_arbitrary(id);
    let most = NonZeroUsize::new(7).unwrap();
    let end = loop {
        match stream.read_chunk_unpin(most).await {
            Ok(Some(segment)) => {
                let mut chunk = segment.chunk;
                let mut streams = common.streams.borrow_mut();
                let got = &mut streams.get_mut(&id).unwrap().octets;
                for octet in chunk.copy_to_bytes(chunk.remaining()) {
                    assert!(arbitrary || octet == content(*got), "{octet} at {got}");
                    *got += 1;
                }
            }
            Ok(None) => break Ended::Finished,
            Err(StreamError::Ended { .. }) => break Ended::Gone,
            Err(error) => {
                break Ended::Reset(error.peer_code().expect("the connection goes on"));
            }
        }
    };
    common.streams.borrow_mut().get_mut(&id).unwrap().end = Some(end);
}

/// Ends the session from this side, or asks the peer to end it.
pub async fn command<R: RequestStreamRole>(
    mut writer: SessionWriter<
        Connection,
        R,
        hatate_connection_web_transport::LocalSession<Connection, R>,
    >,
    kind: u8,
    common: &Common,
) -> SessionWriter<Connection, R, hatate_connection_web_transport::LocalSession<Connection, R>> {
    // It fails when the session is over.
    match kind {
        0 => {
            let message = ApplicationErrorMessage::new("bye".to_owned()).unwrap();
            if writer.close(&CloseSession::new(7, message)).await.is_ok() {
                common.closed.set(true);
            }
        }
        1 => {
            if writer.finish().is_ok() {
                common.closed.set(true);
            }
        }
        2 => {
            let _ = writer.abort(ErrorCode::H3_REQUEST_CANCELLED);
        }
        _ => {
            let _ = writer.request_drain().await;
        }
    }
    writer
}
