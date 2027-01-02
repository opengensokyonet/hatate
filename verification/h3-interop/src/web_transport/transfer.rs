//! Files over the streams and datagrams of a session, as `webtransport.md` has
//! them: `GET <name>` asks for a file. On a bidirectional stream the file alone
//! is the answer; on a unidirectional one and in a datagram `PUSH <name>` and a
//! line feed come before it.

use core::{cell::RefCell, num::NonZeroUsize, time::Duration};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read as _, Write as _},
    path::Path,
    rc::Rc,
};

use bytes::{Buf as _, Bytes, BytesMut};
use futures_util::future::{join3, try_join, try_join_all};
use hatate_connection::quic::BidirectionalStream;
use hatate_connection_web_transport::{
    Receive, Send, SharedSession, StreamsEndedError, WtDatagramSender,
};
use nitori_io::{
    ReadChunkHostExt as _, ReceiveItemHostExt as _,
    calls::{SendHostExt as _, WriteAllHostExt as _},
};
use snafu::{OptionExt as _, ResultExt as _, Snafu, ensure};
use tokio::task::{JoinError, JoinSet};

use super::{
    environment::Carrier,
    names::{FileName, FileNameError},
    session::Connection,
};
use crate::AnyError;

/// How much of a stream or of a file is taken at once.
const CHUNK: NonZeroUsize = NonZeroUsize::new(64 * 1024).unwrap();
/// How long what comes before a file, or asks for one, may be.
const LONGEST_HEAD: usize = 4096;
/// How long no file may come in a datagram before those that are missing are
/// asked for again: datagrams get lost, and QUIC does not send them again.
const ASK_AGAIN: Duration = Duration::from_millis(500);

/// Why a file is not transferred.
#[derive(Debug, Snafu)]
pub(super) enum TransferError {
    /// The session opens no stream.
    #[snafu(display("cannot open a stream"))]
    Open { source: AnyError },
    /// The session gives no more streams of the peer.
    #[snafu(display("the session ended before every file came"))]
    Accept { source: StreamsEndedError },
    /// The session gives no more datagrams.
    #[snafu(display("the session ended before every file came in a datagram"))]
    NoMoreDatagrams,
    /// A stream cannot be read.
    #[snafu(display("cannot read the stream"))]
    ReadStream { source: AnyError },
    /// A stream cannot be written.
    #[snafu(display("cannot write the stream"))]
    WriteStream { source: AnyError },
    /// A stream cannot be ended.
    #[snafu(display("cannot end the stream"))]
    FinishStream { source: AnyError },
    /// Datagrams cannot be received.
    #[snafu(display("cannot receive datagrams"))]
    ReceiveDatagram { source: AnyError },
    /// A datagram cannot be sent.
    #[snafu(display("cannot send the datagram"))]
    SendDatagram { source: AnyError },
    /// What should ask for a file does not.
    #[snafu(display("{:?} is no GET", String::from_utf8_lossy(got)))]
    NoGet { got: Vec<u8> },
    /// What should bring a file does not.
    #[snafu(display("{:?} is no PUSH", String::from_utf8_lossy(got)))]
    NoPush { got: Vec<u8> },
    /// The peer names no file.
    #[snafu(display("the peer names no file"))]
    InvalidName { source: FileNameError },
    /// The peer sends a file that was not asked for, or sends it twice.
    #[snafu(display("{name} was not asked for, or came already"))]
    NotWanted { name: FileName },
    /// A file to send cannot be read.
    #[snafu(display("cannot read {name}"))]
    ReadFile { name: FileName, source: io::Error },
    /// The reply cannot fit in a UDP datagram.
    #[snafu(display("{name} is too large for a datagram"))]
    DatagramFileTooLarge { name: FileName },
    /// A file cannot be saved.
    #[snafu(display("cannot save {name}"))]
    SaveFile { name: FileName, source: io::Error },
    /// The task of a stream failed.
    #[snafu(display("the task of a stream failed"))]
    Task { source: JoinError },
}

impl TransferError {
    pub(super) fn layer(&self) -> crate::LogLayer {
        match self {
            Self::Open { .. }
            | Self::Accept { .. }
            | Self::NoMoreDatagrams
            | Self::ReadStream { .. }
            | Self::WriteStream { .. }
            | Self::FinishStream { .. }
            | Self::ReceiveDatagram { .. }
            | Self::SendDatagram { .. } => crate::LogLayer::Wt,
            _ => crate::LogLayer::App,
        }
    }
}

// ---- asking for files ----

/// The files that were asked for and are not saved yet, each with whether it
/// is coming.
pub(super) struct Wanted(RefCell<BTreeMap<FileName, bool>>);

impl Wanted {
    pub(super) fn new(files: &[FileName]) -> Self {
        Self(RefCell::new(
            files.iter().map(|name| (name.clone(), false)).collect(),
        ))
    }

    pub(super) fn missing(&self) -> Vec<FileName> {
        self.0.borrow().keys().cloned().collect()
    }

    fn is_empty(&self) -> bool {
        self.0.borrow().is_empty()
    }

    /// Whether `name` is still to come. It is coming then, so that this is so
    /// once for each file.
    fn begin(&self, name: &FileName) -> bool {
        self.0
            .borrow_mut()
            .get_mut(name)
            .is_some_and(|coming| !core::mem::replace(coming, true))
    }

    /// Notes that all of `name` is saved.
    fn done(&self, name: &FileName) {
        self.0.borrow_mut().remove(name);
    }
}

/// Asks for `wanted` over `carrier`, all at once, and saves what comes in
/// `directory`.
pub(super) async fn fetch<S: Connection>(
    session: &SharedSession<S>,
    carrier: Carrier,
    wanted: &Rc<Wanted>,
    directory: &Rc<Path>,
) -> Result<(), TransferError> {
    match carrier {
        Carrier::Unidirectional => fetch_unidirectional(session, wanted, directory).await,
        Carrier::Bidirectional => {
            let files = wanted.missing();
            try_join_all(files.iter().map(async |name| {
                let BidirectionalStream { receive, send } = session
                    .open_bidirectional()
                    .await
                    .map_err(AnyError::from)
                    .context(OpenSnafu)?;
                try_join(
                    send_whole(send, get(name)),
                    save(receive, name, directory, Bytes::new()),
                )
                .await?;
                wanted.done(name);
                Ok(())
            }))
            .await
            .map(drop)
        }
        Carrier::Datagram => fetch_datagrams(session, wanted, directory).await,
    }
}

async fn fetch_unidirectional<S: Connection>(
    session: &SharedSession<S>,
    wanted: &Rc<Wanted>,
    directory: &Rc<Path>,
) -> Result<(), TransferError> {
    let files = wanted.missing();
    let ask = try_join_all(files.iter().map(async |name| {
        let send = session
            .open_unidirectional()
            .await
            .map_err(AnyError::from)
            .context(OpenSnafu)?;
        send_whole(send, get(name)).await
    }));
    let take = async {
        let mut streams = JoinSet::new();
        for _ in &files {
            let receive = session.accept_unidirectional().await.context(AcceptSnafu)?;
            let (wanted, directory) = (Rc::clone(wanted), Rc::clone(directory));
            streams.spawn_local(async move {
                let taken = take_push(receive, &wanted, &directory).await;
                // the others may not come then
                if let Err(error) = &taken {
                    eprintln!(
                        "{} a stream of the peer failed: {}",
                        error.layer().for_error(error),
                        crate::report(error)
                    );
                }
                taken
            });
        }
        while let Some(taken) = streams.join_next().await {
            taken.context(TaskSnafu)??;
        }
        Ok(())
    };
    try_join(ask, take).await.map(drop)
}

/// Saves the file that comes on `receive` after its name.
async fn take_push<S: Connection>(
    mut receive: Receive<S>,
    wanted: &Wanted,
    directory: &Path,
) -> Result<(), TransferError> {
    let mut head = BytesMut::new();
    let (name, start) = loop {
        if let Some(push) = split_push(&head) {
            break push?;
        }
        match read_chunk(&mut receive).await? {
            Some(chunk) => head.extend_from_slice(&chunk),
            None => {
                return NoPushSnafu {
                    got: excerpt(&head),
                }
                .fail();
            }
        }
    };
    ensure!(wanted.begin(&name), NotWantedSnafu { name });
    let start = head.split_off(start).freeze();
    save(receive, &name, directory, start).await?;
    wanted.done(&name);
    Ok(())
}

async fn fetch_datagrams<S: Connection>(
    session: &SharedSession<S>,
    wanted: &Wanted,
    directory: &Path,
) -> Result<(), TransferError> {
    let mut arrived = session.datagram_receiver().clone();
    let mut sender = session.datagram_sender().clone();
    let mut ask = || {
        let files = wanted.missing();
        for name in &files {
            send_datagram(&mut sender, get(name))?;
        }
        Ok(files.len())
    };
    let mut again = 0;
    ask()?;
    while !wanted.is_empty() {
        let received = arrived.receive_item_unpin();
        let Ok(datagram) = tokio::time::timeout(ASK_AGAIN, received).await else {
            again += ask()?;
            continue;
        };
        let datagram = datagram
            .map_err(AnyError::from)
            .context(ReceiveDatagramSnafu)?
            .context(NoMoreDatagramsSnafu)?
            .value;
        let Some(push) = split_push(&datagram) else {
            return NoPushSnafu {
                got: excerpt(&datagram),
            }
            .fail();
        };
        let (name, start) = push?;
        // a file that was asked for again can come twice
        if wanted.begin(&name) {
            create(&name.below(directory))
                .and_then(|mut file| file.write_all(&datagram[start..]))
                .context(SaveFileSnafu { name: name.clone() })?;
            wanted.done(&name);
        }
    }
    eprintln!("datagrams asked for again: {again}");
    Ok(())
}

/// Saves `start` and what comes on `receive` as `name`.
async fn save<S: Connection>(
    mut receive: Receive<S>,
    name: &FileName,
    directory: &Path,
    start: Bytes,
) -> Result<(), TransferError> {
    let failed = || SaveFileSnafu { name: name.clone() };
    let mut file = create(&name.below(directory)).with_context(|_| failed())?;
    file.write_all(&start).with_context(|_| failed())?;
    while let Some(chunk) = read_chunk(&mut receive).await? {
        file.write_all(&chunk).with_context(|_| failed())?;
    }
    Ok(())
}

// ---- serving files ----

/// Serves the files in `directory` until the session ends. The limits of the
/// peer's streams bound the tasks. A request that fails is told on standard
/// error, as is one that does not ask for a file.
pub(super) async fn serve<S: Connection>(session: SharedSession<S>, directory: Rc<Path>) {
    let unidirectional = async {
        let mut answers = JoinSet::new();
        while let Ok(receive) = session.accept_unidirectional().await {
            let (session, directory) = (session.clone(), Rc::clone(&directory));
            answers.spawn_local(async move {
                let name = read_get(receive).await?;
                let send = session
                    .open_unidirectional()
                    .await
                    .map_err(AnyError::from)
                    .context(OpenSnafu)?;
                send_file(send, push(&name), &name, &directory).await
            });
            while let Some(answered) = answers.try_join_next() {
                tell(answered);
            }
        }
        while let Some(answered) = answers.join_next().await {
            tell(answered);
        }
    };
    let bidirectional = async {
        let mut answers = JoinSet::new();
        while let Ok(stream) = session.accept_bidirectional().await {
            let directory = Rc::clone(&directory);
            answers.spawn_local(async move {
                let BidirectionalStream { receive, send } = stream;
                let name = read_get(receive).await?;
                send_file(send, Bytes::new(), &name, &directory).await
            });
            while let Some(answered) = answers.try_join_next() {
                tell(answered);
            }
        }
        while let Some(answered) = answers.join_next().await {
            tell(answered);
        }
    };
    let datagrams = async {
        let mut arrived = session.datagram_receiver().clone();
        let mut sender = session.datagram_sender().clone();
        loop {
            let request = match arrived.receive_item_unpin().await {
                Ok(Some(request)) => request,
                Ok(None) => break,
                Err(error) => {
                    eprintln!(
                        "{} cannot receive datagrams: {}",
                        crate::LogLayer::Wt.for_error(&error),
                        crate::report(&error)
                    );
                    break;
                }
            };
            let mut answer = || {
                let name = parse_get(&request.value)?;
                let file = File::open(name.below(&directory))
                    .context(ReadFileSnafu { name: name.clone() })?;
                send_datagram(&mut sender, datagram_reply(&name, file)?)
            };
            tell(Ok(answer()));
        }
    };
    join3(unidirectional, bidirectional, datagrams).await;
}

fn tell(answered: Result<Result<(), TransferError>, JoinError>) {
    if let Err(error) = answered.context(TaskSnafu).flatten() {
        eprintln!(
            "{} a request for a file failed: {}",
            error.layer().for_error(&error),
            crate::report(&error)
        );
    }
}

/// Even a GET for a large stream fixture must not load it all into memory.
/// Stop one byte past the local test profile's datagram ceiling. The sender
/// still checks the actual peer limit including framing.
fn datagram_reply(name: &FileName, file: impl io::Read) -> Result<Bytes, TransferError> {
    let limit = usize::from(sakuya_connection_datagram::RECOMMENDED_MAX_DATAGRAM_FRAME_SIZE);
    let mut answer = push(name).to_vec();
    file.take((limit.saturating_sub(answer.len()) + 1) as u64)
        .read_to_end(&mut answer)
        .context(ReadFileSnafu { name: name.clone() })?;
    ensure!(
        answer.len() <= limit,
        DatagramFileTooLargeSnafu { name: name.clone() }
    );
    Ok(answer.into())
}

/// Writes `head` and the file `name` of `directory`, and ends the stream. The
/// reads block the thread, each for one chunk.
async fn send_file<S: Connection>(
    mut send: Send<S>,
    head: Bytes,
    name: &FileName,
    directory: &Path,
) -> Result<(), TransferError> {
    let failed = || ReadFileSnafu { name: name.clone() };
    let file = File::open(name.below(directory)).with_context(|_| failed())?;
    let mut chunk = head.to_vec();
    loop {
        write(&mut send, &chunk).await?;
        chunk.clear();
        let read = (&file)
            .take(CHUNK.get() as u64)
            .read_to_end(&mut chunk)
            .with_context(|_| failed())?;
        if read == 0 {
            return finish(send);
        }
    }
}

// ---- the messages ----

fn get(name: &FileName) -> Bytes {
    format!("GET {name}").into()
}

fn push(name: &FileName) -> Bytes {
    format!("PUSH {name}\n").into()
}

fn parse_get(message: &[u8]) -> Result<FileName, TransferError> {
    ensure!(
        message.len() <= LONGEST_HEAD,
        NoGetSnafu {
            got: excerpt(message)
        }
    );
    let name = message
        .strip_prefix(b"GET ")
        .and_then(|name| core::str::from_utf8(name).ok())
        .with_context(|| NoGetSnafu {
            got: excerpt(message),
        })?;
    FileName::new(name).context(InvalidNameSnafu)
}

/// The name in the `PUSH` that `message` begins with, and where the file starts.
/// `None` when the line has not ended.
fn split_push(message: &[u8]) -> Option<Result<(FileName, usize), TransferError>> {
    let end = match message
        .iter()
        .take(LONGEST_HEAD)
        .position(|&byte| byte == b'\n')
    {
        Some(end) => end,
        None if message.len() < LONGEST_HEAD => return None,
        None => {
            return Some(
                NoPushSnafu {
                    got: excerpt(message),
                }
                .fail(),
            );
        }
    };
    let line = &message[..end];
    Some(
        line.strip_prefix(b"PUSH ")
            .and_then(|name| core::str::from_utf8(name).ok())
            .with_context(|| NoPushSnafu { got: excerpt(line) })
            .and_then(|name| FileName::new(name).context(InvalidNameSnafu))
            .map(|name| (name, end + 1)),
    )
}

/// The start of `message`, for standard error.
fn excerpt(message: &[u8]) -> Vec<u8> {
    message[..message.len().min(64)].to_vec()
}

/// Reads a stream that asks for a file, up to its end.
async fn read_get<S: Connection>(mut receive: Receive<S>) -> Result<FileName, TransferError> {
    let mut message = BytesMut::new();
    while let Some(chunk) = read_chunk(&mut receive).await? {
        message.extend_from_slice(&chunk);
        ensure!(
            message.len() <= LONGEST_HEAD,
            NoGetSnafu {
                got: excerpt(&message)
            }
        );
    }
    parse_get(&message)
}

// ---- streams, datagrams and files ----

async fn read_chunk<S: Connection>(
    receive: &mut Receive<S>,
) -> Result<Option<Bytes>, TransferError> {
    let segment = receive
        .read_chunk_unpin(CHUNK)
        .await
        .map_err(AnyError::from)
        .context(ReadStreamSnafu)?;
    Ok(segment.map(|segment| {
        let mut chunk = segment.chunk;
        chunk.copy_to_bytes(chunk.remaining())
    }))
}

async fn write<S: Connection>(send: &mut Send<S>, bytes: &[u8]) -> Result<(), TransferError> {
    send.write_all_unpin(bytes, ())
        .await
        .map_err(AnyError::from)
        .context(WriteStreamSnafu)?;
    Ok(())
}

fn finish<S: Connection>(mut send: Send<S>) -> Result<(), TransferError> {
    send.finish()
        .map_err(AnyError::from)
        .context(FinishStreamSnafu)
}

async fn send_whole<S: Connection>(mut send: Send<S>, message: Bytes) -> Result<(), TransferError> {
    write(&mut send, &message).await?;
    finish(send)
}

fn send_datagram<S: Connection>(
    sender: &mut WtDatagramSender<S>,
    message: Bytes,
) -> Result<(), TransferError> {
    sender
        .sync_send_unpin(message, ())
        .map_err(AnyError::from)
        .context(SendDatagramSnafu)
}

/// The file at `path`, with the directories above it.
fn create(path: &Path) -> io::Result<File> {
    if let Some(directory) = path.parent() {
        fs::create_dir_all(directory)?;
    }
    File::create(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_comes_once() {
        let names = ["a", "b"].map(|name| FileName::new(name).unwrap());
        let wanted = Wanted::new(&names);
        assert!(wanted.begin(&names[0]));
        assert!(!wanted.begin(&names[0]));
        assert!(!wanted.begin(&FileName::new("c").unwrap()));
        assert_eq!(wanted.missing(), names);
        wanted.done(&names[0]);
        assert_eq!(wanted.missing(), names[1..]);
        assert!(!wanted.begin(&names[0]));
    }

    #[test]
    fn oversized_datagram_files_are_rejected_without_reading_to_eof() {
        let name = FileName::new("a").unwrap();
        assert_eq!(
            datagram_reply(&name, &b"value"[..]).unwrap(),
            b"PUSH a\nvalue"[..]
        );
        let mut file = io::repeat(42).take(1 << 20);
        assert!(
            matches!(datagram_reply(&name, &mut file), Err(TransferError::DatagramFileTooLarge { name: actual }) if actual == name)
        );
        assert_eq!(file.limit(), (1 << 20) - (65536 - 7));
    }

    #[test]
    fn only_the_push_header_counts_towards_the_limit() {
        let mut message = b"PUSH a\n".to_vec();
        message.resize(LONGEST_HEAD + 1, b'a');
        assert_eq!(split_push(&message).unwrap().unwrap().1, 7);
        message[6] = b'a';
        message[LONGEST_HEAD] = b'\n';
        assert!(matches!(
            split_push(&message),
            Some(Err(TransferError::NoPush { .. }))
        ));
        assert!(matches!(
            parse_get(format!("GET {}", "a".repeat(LONGEST_HEAD - 3)).as_bytes()),
            Err(TransferError::NoGet { .. })
        ));
    }

    #[test]
    fn a_get_names_a_file() {
        assert_eq!(parse_get(b"GET a/b").unwrap().as_str(), "a/b");
        for message in [&b"GET"[..], b"get a", b"PUSH a", b"GET \xff", b""] {
            assert!(matches!(
                parse_get(message),
                Err(TransferError::NoGet { .. })
            ));
        }
        assert!(matches!(
            parse_get(b"GET ../a"),
            Err(TransferError::InvalidName { .. })
        ));
    }

    #[test]
    fn a_push_ends_its_name_with_a_line_feed() {
        let (name, start) = split_push(b"PUSH a\nb\nc").unwrap().unwrap();
        assert_eq!((name.as_str(), start), ("a", 7));
        assert!(split_push(b"PUSH a").is_none());
        assert!(matches!(
            split_push(b"GET a\n"),
            Some(Err(TransferError::NoPush { .. }))
        ));
    }
}
