//! What the endpoints do on an established session, which is the same on both
//! sides.

use core::{fmt, pin::pin, time::Duration};
use std::{fs, io, path::Path, rc::Rc};

use futures_util::future::{Either, join, join3, select};
use hatate_connection::{
    ConnectionChoices, ReadRequestStreamError, RequestStreamRole, error::ConnectionEndedError,
    quic::QuicLayer,
};
use hatate_connection_web_transport::{
    NextEventError, ReceivedClose, RunningSession, SessionDriver, SessionEvent, SessionReader,
    SessionWriter, WebTransportConnection,
};
use iku_structured_fields::String as SfString;
use iku_web_transport::{ApplicationErrorMessage, CloseSession};

use snafu::{IntoError as _, OptionExt as _, ResultExt as _, Snafu, ensure};

use super::{
    environment::Carrier,
    names::FileName,
    request::ENDING,
    transfer::{self, TransferError, Wanted},
};
use crate::{AnyError, dial::STEP};

/// How long the files of a session may take. The runner stops a test case after
/// 60 seconds, and nothing is told then.
const TRANSFER: Duration = Duration::from_secs(50);
/// How many of the files that are missing are named.
const NAMED: usize = 10;

/// A connection of either side with WebTransport, whose errors can be told.
pub(super) trait Connection:
    WebTransportConnection<Choices: ConnectionChoices<Layer: QuicLayer<Error: std::error::Error>>>
    + 'static
{
}

impl<S> Connection for S where
    S: WebTransportConnection<
            Choices: ConnectionChoices<Layer: QuicLayer<Error: std::error::Error>>,
        > + 'static
{
}

/// What this side does on a session.
pub(super) enum Job {
    /// It serves the files in the directory, if there is one to serve, until the
    /// peer closes the session.
    Serve(Rc<Path>),
    /// It asks for files, saves them in the directory, and closes the session.
    Fetch {
        carrier: Carrier,
        files: Vec<FileName>,
        downloads: Rc<Path>,
    },
    /// It closes the session.
    Close,
}

/// Why a session did not do what it was made for.
#[derive(Debug, Snafu)]
pub(super) enum SessionError {
    /// The files take too long.
    #[snafu(display("{missing} files did not come within {TRANSFER:?}"))]
    FilesTimedOut { missing: usize },
    /// A file did not come.
    #[snafu(display("not every file came"))]
    Transfer { source: TransferError },
    /// The session cannot be closed.
    #[snafu(display("cannot close the session"))]
    CloseSession { source: AnyError },
    /// The session takes too long to close.
    #[snafu(display("cannot close the session within {STEP:?}"))]
    CloseSessionTimedOut,
    /// The session does not end after this side closed it.
    #[snafu(display("the session does not end after its close"))]
    EndTimedOut,
    /// The connection ended before the peer closed the session, and tells why
    /// itself.
    #[snafu(display("the connection ended before the peer closed the session"))]
    ConnectionEnded { source: ConnectionEndedError },
    /// The session ended without a close of the peer.
    #[snafu(display("the peer did not close the session"))]
    NotClosed { source: AnyError },
    /// The peer closed the session with an error.
    #[snafu(display("the peer closed the session with {code}, {message:?}"))]
    ClosedWith { code: u32, message: String },
    /// The peer takes too long to ask for files and to close the session.
    #[snafu(display("the peer did not close the session within {TRANSFER:?}"))]
    CloseTimedOut,
}

impl SessionError {
    pub(super) fn layer(&self) -> crate::LogLayer {
        match self {
            Self::Transfer { source } => source.layer(),
            Self::ConnectionEnded { source } => crate::LogLayer::http_end(&source.end),
            Self::FilesTimedOut { .. } => crate::LogLayer::App,
            _ => crate::LogLayer::Wt,
        }
    }
}

/// Does `job` on `session`, up to the end of the session.
pub(super) async fn run<S: Connection, R: RequestStreamRole + 'static>(
    session: RunningSession<S, R, hatate_connection_web_transport::LocalSession<S, R>>,
    job: Job,
) -> Result<(), SessionError> {
    let RunningSession {
        session,
        driver,
        mut reader,
        mut writer,
    } = session;
    match job {
        Job::Serve(directory) => {
            let serving = join3(driver, transfer::serve(session, directory), async {
                let close = peer_close(&mut reader).await?;
                let kind = match &close {
                    ReceivedClose::Fin => "fin",
                    ReceivedClose::Capsule { .. } => "capsule",
                };
                eprintln!(
                    "layer=wt peer-close={kind} code={}",
                    close.application_error_code()
                );
                ensure!(
                    close.application_error_code() == 0,
                    ClosedWithSnafu {
                        code: close.application_error_code(),
                        message: close.application_error_message(),
                    }
                );
                Ok(())
            });
            let (_, (), closed) = tokio::time::timeout(TRANSFER, serving)
                .await
                .ok()
                .context(CloseTimedOutSnafu)?;
            closed
        }
        Job::Fetch {
            carrier,
            files,
            downloads,
        } => {
            let work = async {
                let wanted = Rc::new(Wanted::new(&files));
                let fetched = tokio::time::timeout(
                    TRANSFER,
                    transfer::fetch(&session, carrier, &wanted, &downloads),
                )
                .await;
                let missing = wanted.missing();
                for name in missing.iter().take(NAMED) {
                    eprintln!("layer=app {name} did not come");
                }
                let outcome = match fetched {
                    Ok(fetched) => fetched.context(TransferSnafu),
                    Err(_) => FilesTimedOutSnafu {
                        missing: missing.len(),
                    }
                    .fail(),
                };
                let closed = close(&mut writer, outcome.is_err()).await;
                outcome.and(closed)
            };
            until_closed(driver, &mut reader, work, TRANSFER + 2 * STEP).await
        }
        Job::Close => {
            let work = close(&mut writer, false);
            until_closed(driver, &mut reader, work, 2 * STEP).await
        }
    }
}

/// Does `work`, which closes the session, within `limit`. Then waits until the peer
/// closed its side too: a connection that is closed before drops what the peer has
/// not read yet, such as the close of the session.
async fn until_closed<S: Connection, R: RequestStreamRole + 'static>(
    driver: SessionDriver<S, R, hatate_connection_web_transport::LocalSession<S, R>>,
    reader: &mut SessionReader<S, R, hatate_connection_web_transport::LocalSession<S, R>>,
    work: impl Future<Output = Result<(), SessionError>>,
    limit: Duration,
) -> Result<(), SessionError> {
    // this side closes the session, so its reader has nothing to tell
    let work = pin!(tokio::time::timeout(limit, join(peer_close(reader), work)));
    let driver = pin!(driver);
    let (outcome, driver) = match select(driver, work).await {
        Either::Left((_, work)) => (work.await, None),
        Either::Right((outcome, driver)) => (outcome, Some(driver)),
    };
    let (_, outcome) = outcome.ok().context(EndTimedOutSnafu)?;
    // why a session failed is told before the runner stops the test case
    let limit = if outcome.is_ok() { STEP } else { ENDING };
    if let Some(driver) = driver
        && tokio::time::timeout(limit, driver).await.is_err()
    {
        // the files are there all the same
        eprintln!("layer=wt the peer did not close its side of the session within {limit:?}");
    }
    outcome
}

/// Closes the session of `writer`, with an error if its work `failed`.
async fn close<S: Connection, R: RequestStreamRole + 'static>(
    writer: &mut SessionWriter<S, R, hatate_connection_web_transport::LocalSession<S, R>>,
    failed: bool,
) -> Result<(), SessionError> {
    let (code, message) = if failed { (1, "failed") } else { (0, "") };
    // invariant: the message is shorter than 1024 bytes
    let message = ApplicationErrorMessage::new(message.to_owned()).expect("a short message");
    let close = CloseSession::new(code, message);
    tokio::time::timeout(STEP, writer.close(&close))
        .await
        .ok()
        .context(CloseSessionTimedOutSnafu)?
        .map_err(AnyError::from)
        .context(CloseSessionSnafu)
}

/// Reads the capsules of the session until the peer closes it.
async fn peer_close<S: Connection, R: RequestStreamRole + 'static>(
    reader: &mut SessionReader<S, R, hatate_connection_web_transport::LocalSession<S, R>>,
) -> Result<ReceivedClose<Metadata<S>>, SessionError> {
    loop {
        match reader.next_event().await.map_err(not_closed)? {
            SessionEvent::Closed(close) => return Ok(close),
            // whoever asks for files closes the session once it has them
            SessionEvent::DrainRequested(_) => eprintln!("the peer asks to drain the session"),
            SessionEvent::UninterpretedCapsuleReceived(capsule) => drop(capsule),
        }
    }
}

/// Why the peer did not close a session whose capsules end with `error`.
fn not_closed<E: std::error::Error + 'static>(error: NextEventError<E>) -> SessionError {
    match error {
        NextEventError::Read {
            source: ReadRequestStreamError::ConnectionEnded { source },
        } => SessionError::ConnectionEnded { source },
        error => NotClosedSnafu.into_error(error.into()),
    }
}

/// The metadata of what the layer of `S` receives.
type Metadata<S> = hatate_connection::quic::Metadata<
    <<S as hatate_connection::SharedConnection>::Choices as ConnectionChoices>::Layer,
>;

/// The file the runner reads the negotiated protocol from.
const NEGOTIATED: &str = "negotiated_protocol.txt";

/// Saves the application protocol of a session below `downloads`.
pub(super) fn save_protocol(downloads: &Path, protocol: &SfString) -> io::Result<()> {
    fs::create_dir_all(downloads)?;
    fs::write(downloads.join(NEGOTIATED), protocol.as_str())
}

/// `protocol` for standard error.
pub(super) fn describe(protocol: Option<&SfString>) -> impl fmt::Display + use<> {
    protocol.map_or_else(
        || "no application protocol".to_owned(),
        |protocol| format!("the application protocol {}", protocol.as_str()),
    )
}

#[cfg(test)]
mod tests {
    use hatate_connection::error::ConnectionEnd;

    use super::*;

    #[test]
    fn the_end_of_the_connection_is_told_from_that_of_the_stream() {
        let ended = NextEventError::<io::Error>::Read {
            source: ConnectionEndedError {
                end: ConnectionEnd::DriverDropped,
            }
            .into(),
        };
        assert!(matches!(
            not_closed(ended),
            SessionError::ConnectionEnded { .. }
        ));
        let truncated = NextEventError::<io::Error>::Truncated;
        assert!(matches!(
            not_closed(truncated),
            SessionError::NotClosed { .. }
        ));
    }
}
