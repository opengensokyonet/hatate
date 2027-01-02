//! HTTP/3 over a network that loses, repeats, corrupts, reorders and delays
//! datagrams, has a small rate, and gives the client other addresses, with
//! requests of all kinds at once.
//!
//! Fixed scenarios change a live path. A seed determines the other runs.
//! Every byte read must match what was sent. Requests and connections end in
//! a way allowed by what the two sides did to them. In the end the client can
//! open as many requests as at the start and use the credit of the connection
//! again, both connections and what serves them have ended, and no task has
//! panicked.
//!
//! The tests run a few seeds. For more, `HATATE_BAD_NETWORK_SEEDS` is how many
//! and `HATATE_BAD_NETWORK_FROM` the first of them; the runs go on after a
//! failure, and the test names every seed that failed.
use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    env,
    fmt::Debug,
    future::Future,
    num::NonZeroUsize,
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Rc,
    sync::{Arc, Mutex, Once},
    time::Duration,
};

use bytes::{Buf as _, Bytes};
use hatate_connection::{
    ConnectionConfig, ConnectionCore, ConnectionHandle, Data, HeadersFrame, Http, LayerChoices,
    OpenRequestError, QpackConfig, ReadRequestStreamError, ReceiveEnd, Removed, RequestStreamFrame,
    SendEnd, WriteRequestStreamError,
    error::ConnectionEnd,
    quic::{
        BidirectionalStream, CloseReason, ConnectionClose, LayerEnd, PeerResetCode as _,
        PeerStopCode as _, QuicLayer, SendDatagramError,
    },
};
use hatate_connection_datagram::{HttpDatagramControl as _, SendHttpDatagramError};
use hatate_connection_extended_connect::Headers;
use hatate_connection_web_transport::{
    ReadResponseError, ResponseHeaders, Session, SessionEnd, SessionEvent,
};
use hatate_wire::{Role, error_code::ErrorCode, frame::GoawayId};
use hatate_wire_web_transport::StreamErrorCode;
use nitori_codec::EncodeInto as _;
use nitori_hetero::list::list;
use nitori_io::{
    ReadChunkExt as _, ReadChunkHostExt as _, ReceiveItemHostExt as _,
    calls::{SendError, SendHostExt as _, WriteAllError, WriteAllHostExt as _},
};

use sakuya_connection::prelude::*;
use sakuya_endpoint_v1::config::BindingDeclarations;
use sakuya_test_support::network::Direction;
use sakuya_var_int::VarInt;
use tokio::{
    sync::watch,
    task::{JoinError, JoinHandle, JoinSet, LocalSet, spawn_local},
    time::{sleep, timeout},
};

mod plan;
mod wire;

use plan::{Action, Plan, Scenario, SessionLoad, content, heartbeat};
use wire::{Wire, server_address};

use crate::{
    Http3Config, Http3Handle, Layer,
    endpoints::{Service, Sessions},
    get, http3, ok, quic_layer, read_to_end,
};

/// How long a request may take on the paused clock, with those that hold it
/// up: the slowest networks carry some thousand bytes in a second.
const LIMIT: Duration = Duration::from_secs(1_200);

/// How long what follows from the end of something may take.
const SHORTLY: Duration = Duration::from_secs(120);

/// The connection of HTTP/3 that its handles share.
type Shared<C> = Arc<Mutex<ConnectionCore<C>>>;

/// What a unidirectional stream of a session is for, which its first byte says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StreamUse {
    /// The client sends all of the content.
    Whole,
    /// The client resets it.
    Reset,
    /// The server stops it.
    Stopped,
}

impl From<u8> for StreamUse {
    fn from(number: u8) -> Self {
        match number % 3 {
            0 => Self::Whole,
            1 => Self::Reset,
            _ => Self::Stopped,
        }
    }
}

const RESET: StreamErrorCode = StreamErrorCode::new(61);
const STOPPED: StreamErrorCode = StreamErrorCode::new(62);

const CANCELLED: ErrorCode = ErrorCode::H3_REQUEST_CANCELLED;
const ROOM: NonZeroUsize = NonZeroUsize::new(4096).unwrap();

/// How one direction of a request ended for one side.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Ending {
    /// With all of the content.
    Whole,
    /// This side read as much as it wanted.
    Enough,
    /// The peer reset it, or stopped it.
    Peer(ErrorCode),
    /// In a way that no run allows.
    Failed(String),
}

impl Ending {
    fn of(code: Option<ErrorCode>, error: &dyn Debug) -> Self {
        code.map_or_else(|| Self::Failed(format!("{error:?}")), Self::Peer)
    }
}

/// Reads `$content` from a request stream of `$layer`, until its end or `$stop`
/// bytes.
macro_rules! read_content {
    ($layer:ty, $receive:expr, $content:expr, $stop:expr) => {
        read_content!($layer, $receive, $content, $stop, None)
    };
    ($layer:ty, $receive:expr, $content:expr, $stop:expr, $tail:expr) => {{
        let mut tail: Option<Headers> = $tail;
        let content: &Bytes = &$content;
        let stop: usize = $stop;
        let mut read = 0;
        'content: loop {
            if read >= stop {
                break Ending::Enough;
            }
            let failed = |error| match &error {
                ReadRequestStreamError::Stream { source } => {
                    let code = <$layer as QuicLayer>::ReceiveStream::reset_code(&source.source);
                    Ending::of(code, &error)
                }
                _ => Ending::of(None, &error),
            };
            let mut payload = match $receive
                .part_mut::<hatate_connection::Http>()
                .next_frame::<Headers>()
                .await
            {
                Ok(Some(RequestStreamFrame::Data(payload))) => payload,
                Ok(Some(RequestStreamFrame::Headers(head))) if tail.is_some() => {
                    assert_eq!(read, content.len());
                    assert_eq!(Some(head.unwrap()), tail.take());
                    continue;
                }
                Ok(Some(_)) => break Ending::Failed("another frame".into()),
                Ok(None) if tail.is_some() => break Ending::Failed("missing trailers".into()),
                Ok(None) if read == content.len() => break Ending::Whole,
                Ok(None) => break Ending::Failed(format!("an end after {read} bytes")),
                Err(error) => break failed(error),
            };
            loop {
                match payload.read_chunk(ROOM).await {
                    Ok(Some(segment)) => {
                        let mut chunk = segment.chunk;
                        let chunk = chunk.copy_to_bytes(chunk.remaining());
                        let expected = content.get(read..read + chunk.len());
                        assert!(expected == Some(&chunk[..]), "other bytes from {read} on");
                        read += chunk.len();
                        if read >= stop {
                            break 'content Ending::Enough;
                        }
                    }
                    Ok(None) => break,
                    Err(error) => break 'content failed(error),
                }
            }
        }
    }};
}

/// Writes `$content` to a request stream of `$layer`, in frames of different
/// lengths.
macro_rules! write_content {
    ($layer:ty, $send:expr, $content:expr) => {{
        let mut content: Bytes = $content;
        let mut length = 1;
        loop {
            if content.is_empty() {
                break Ending::Whole;
            }
            length = length * 5 % 20_011;
            let piece = content.split_to(length.min(content.len()));
            match Data(piece)
                .encode_into($send.part_mut::<hatate_connection::Http>())
                .await
            {
                Ok(()) => {}
                Err(WriteRequestStreamError::Payload {
                    source: WriteAllError::Receiver { source, .. },
                }) => {
                    let code = <$layer as QuicLayer>::SendStream::stop_code(&source);
                    break Ending::of(code, &source);
                }
                Err(error) => break failed_write!($layer, error),
            }
        }
    }};
}

macro_rules! failed_write {
    ($layer:ty, $error:expr) => {
        match $error {
            WriteRequestStreamError::Stream { source } => {
                let code = <$layer as QuicLayer>::SendStream::stop_code(&source.source);
                Ending::of(code, &source)
            }
            // GOAWAY may arrive once the request is under way
            WriteRequestStreamError::Goaway { .. } => Ending::Peer(ErrorCode::H3_REQUEST_REJECTED),
            error => Ending::of(None, &error),
        }
    };
}

/// Writes the headers `$head`, `$content` and the end of a message.
macro_rules! write_message {
    ($layer:ty, $send:expr, $head:expr, $content:expr) => {{
        match HeadersFrame($head)
            .encode_into($send.part_mut::<hatate_connection::Http>())
            .await
        {
            Ok(()) => match write_content!($layer, $send, $content) {
                Ending::Whole => match $send.take::<hatate_connection::Http>().value.finish() {
                    Ok(()) => Ending::Whole,
                    Err(hatate_connection::FinishRequestStreamError::Stream { source }) => {
                        let code = <$layer as QuicLayer>::SendStream::stop_code(&source.source);
                        Ending::of(code, &source)
                    }
                    Err(error) => Ending::of(None, &error),
                },
                ending => ending,
            },
            Err(error) => failed_write!($layer, error),
        }
    }};
}

/// Where each request is, for the message of a run that does not end.
#[derive(Default)]
struct Progress {
    client: RefCell<Vec<&'static str>>,
    server: RefCell<Vec<&'static str>>,
    /// The requests that the server took.
    taken: RefCell<BTreeSet<usize>>,
    serving: Cell<usize>,
    /// Hold both ordinary requests at the server until their headers arrive.
    concurrent: Option<tokio::sync::Barrier>,
    established: tokio::sync::Notify,
    changed: tokio::sync::Notify,
    /// The HTTP datagrams that the client sent in requests for an echo.
    sent: Cell<usize>,
    /// Those of them that came back.
    echoed: Cell<usize>,
}

impl Progress {
    /// The requests that the client is not done with, and where they are on
    /// each side.
    fn unfinished(&self, plan: &Plan) -> Vec<(usize, Action, &'static str, &'static str)> {
        let (client, server) = (self.client.borrow(), self.server.borrow());
        (0..plan.requests.len())
            .filter(|index| client[*index] != "done")
            .map(|index| {
                let action = plan.requests[index].action;
                (index, action, client[index], server[index])
            })
            .collect()
    }
}

/// What a run met.
#[derive(Debug)]
#[expect(dead_code, reason = "most fields are only printed for each seed")]
pub struct Report {
    /// The datagrams to the server and to the client.
    datagrams: [usize; 2],
    lost: [usize; 2],
    /// The datagrams that the queues of the bottleneck had no room for.
    queued_out: [usize; 2],
    /// The datagrams that arrived with another byte.
    corrupted: [usize; 2],
    /// The requests that GOAWAY turned away.
    turned_away: usize,
    /// The HTTP datagrams that the client sent in requests for an echo, and
    /// those that came back.
    echoed: [usize; 2],
    /// Whether the peer of the side that closed did not hear of it, and timed
    /// out.
    timed_out: bool,
}

/// Whether the layer took a datagram to send: it may have no room for more
/// while the connection is slow, and the datagram is then lost.
fn queued<E: Debug>(sent: Result<(), SendError<SendHttpDatagramError<E>>>) -> bool {
    match sent {
        Ok(()) => true,
        Err(SendError::Receiver {
            source:
                SendHttpDatagramError::Layer {
                    source: SendDatagramError::QueueFull,
                },
        }) => false,
        Err(error) => panic!("the datagram is not sent: {error:?}"),
    }
}

/// Panics if the task did.
fn joined<T>(result: Result<T, JoinError>) -> T {
    match result {
        Ok(value) => value,
        Err(error) => std::panic::resume_unwind(error.into_panic()),
    }
}

/// The streams and datagram queues belong to the connection.
mod owned {
    use super::*;
    use crate::endpoints::owned::{ClientComposition, Connected, ServerComposition, start};
    include!("bad_network/load.rs");
}

/// The streams and datagram queues have locks of their own.
mod locked {
    use super::*;
    use crate::endpoints::locked::{ClientComposition, Connected, ServerComposition, start};
    include!("bad_network/load.rs");
}

fn variable(name: &str) -> Option<u64> {
    let value = env::var(name).ok()?;
    Some(
        value
            .parse()
            .unwrap_or_else(|_| panic!("{name} is a number")),
    )
}

thread_local! {
    /// The panics on this thread in the run under way.
    static PANICS: Cell<usize> = const { Cell::new(0) };
}

/// Counts panics in [`PANICS`]: nobody awaits the tasks that forward the
/// datagrams or drive the endpoints, whose panics would pass for losses.
fn count_panics() {
    static COUNTED: Once = Once::new();
    COUNTED.call_once(|| {
        let report = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            PANICS.set(PANICS.get() + 1);
            report(info);
        }));
    });
}

fn run_plan<F: Future<Output = Report>>(plan: Plan, load: impl Fn(Rc<Plan>) -> F) -> Report {
    count_panics();
    PANICS.set(0);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let report = LocalSet::new().block_on(&runtime, load(Rc::new(plan)));
    drop(runtime);
    assert_eq!(PANICS.get(), 0, "tasks panicked");
    report
}

fn run_seeds<F: Future<Output = Report>>(load: impl Fn(Rc<Plan>) -> F) {
    let count = variable("HATATE_BAD_NETWORK_SEEDS");
    let first = variable("HATATE_BAD_NETWORK_FROM").unwrap_or(0);
    let mut failed = Vec::new();
    let [mut runs, mut timed_out, mut sent, mut back] = [0; 4];
    for seed in first..first + count.unwrap_or(12) {
        let run = AssertUnwindSafe(|| run_plan(Plan::new(seed), &load));
        match catch_unwind(run) {
            Ok(report) => {
                println!("seed {seed}: {report:?}");
                runs += 1;
                timed_out += usize::from(report.timed_out);
                sent += report.echoed[0];
                back += report.echoed[1];
            }
            Err(_) => {
                eprintln!("seed {seed} failed: {:?}", Plan::new(seed));
                failed.push(seed);
            }
        }
    }
    assert!(failed.is_empty(), "the seeds that failed: {failed:?}");
    assert!(
        runs < 10 || timed_out * 2 <= runs,
        "{timed_out} of {runs} did not hear of the close"
    );
    // a run may lose nearly all of its few, and none is sent again
    assert!(
        sent < 100 || back * 10 >= sent,
        "{back} of {sent} came back"
    );
}

#[test]
fn requests_of_all_kinds_on_connections_that_own_their_streams() {
    run_seeds(owned::load);
}

#[test]
fn requests_of_all_kinds_on_connections_with_locked_streams() {
    run_seeds(locked::load);
}

fn check_path(scenario: Scenario) {
    for report in [
        run_plan(Plan::fixed(scenario), owned::load),
        run_plan(Plan::fixed(scenario), locked::load),
    ] {
        assert!(!report.timed_out, "{report:?}");
        assert_eq!(report.turned_away, 0);
    }
}

#[test]
fn concurrent_get_and_post_survive_a_silent_path_mtu_reduction() {
    check_path(Scenario::Shrink);
}

#[test]
fn requests_resume_at_a_new_address_after_a_blackhole() {
    check_path(Scenario::BlackholeAndRebind);
}

#[test]
fn web_transport_survives_loss_reordering_duplication_mtu_change_and_migration() {
    check_path(Scenario::WebTransport);
}
