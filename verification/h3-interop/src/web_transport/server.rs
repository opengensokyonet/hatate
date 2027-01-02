//! The server: it takes sessions until it is stopped, with the directories of
//! `/www` as endpoints, one at a time on a connection. It serves the files of the
//! endpoint until the client closes the session, or asks the client for the files
//! that `REQUESTS` has for the endpoint and closes the session. The application
//! protocol of a session goes to `negotiated_protocol.txt` before the client gets
//! the answer.

use std::{io, process::ExitCode, rc::Rc};

use futures_util::future::join;
use hatate_connection::ConnectionHandle;
use snafu::{ResultExt as _, Snafu};
use tokio::task::{JoinError, JoinSet};

use super::{
    environment::{Requests, ServerEnvironment, TestCase},
    http::{ServerHttp3, ServerShared},
    request::{self, AnswerError, Request, ServerStream},
    session::{self, Job, SessionError},
};
use crate::{
    composition::Announce,
    http3,
    listen::{Listen, ServeError, serve},
};

/// Runs the server in the environment the runner gives.
pub fn main() -> ExitCode {
    Announce::WebTransport.log("server");
    let environment = match ServerEnvironment::read() {
        Ok(environment) => environment,
        Err(error) => {
            eprintln!("server: layer=app {}", crate::report(&error));
            return ExitCode::from(error.exit_code());
        }
    };
    crate::run_local(async {
        match run(environment).await {
            Ok(never) => never,
            Err(error) => {
                eprintln!(
                    "server: {} {}",
                    error.layer().for_error(&error),
                    crate::report(&error)
                );
                ExitCode::FAILURE
            }
        }
    })
}

/// Why a request has no session, or its session failed.
#[derive(Debug, Snafu)]
enum RequestError {
    /// The request is not answered.
    #[snafu(transparent)]
    Answer { source: AnswerError },
    /// The application protocol cannot be saved.
    #[snafu(display("cannot save the application protocol"))]
    SaveProtocol { source: io::Error },
    /// The session failed.
    #[snafu(display("the session failed"))]
    Session { source: SessionError },
}

impl RequestError {
    fn layer(&self) -> crate::LogLayer {
        match self {
            Self::Answer {
                source: AnswerError::DeclareRequested { .. },
            } => crate::LogLayer::Wt,
            Self::Answer { .. } => crate::LogLayer::H3,
            Self::SaveProtocol { .. } => crate::LogLayer::App,
            Self::Session { source } => source.layer(),
        }
    }
}

async fn run(environment: ServerEnvironment) -> Result<!, ServeError> {
    let environment = Rc::new(environment);
    let common = &environment.shared.common;
    let listen = Listen {
        address: environment.address,
        certs: environment.certs.clone(),
        key_log: common.key_log.clone(),
        qlog_dir: common.qlog_dir.clone(),
        announce: Announce::WebTransport,
        chacha20_only: false,
        early_data: false,
        always_retry: false,
    };
    serve(listen, move |number, layer| {
        let environment = Rc::clone(&environment);
        async move {
            let (http, driver) = match ServerHttp3::start(layer) {
                Ok(started) => started,
                Err(error) => {
                    eprintln!(
                        "server: layer=h3 cannot start HTTP/3 on connection {number}: {}",
                        crate::report(&error)
                    );
                    return;
                }
            };
            let (end, ()) = join(driver, requests(number, &http, &environment)).await;
            eprintln!(
                "server: HTTP/3 of connection {number} ended: {}",
                http3::describe(&end)
            );
        }
    })
    .await
}

/// Answers the requests of connection `number`, each in a task of its own,
/// until the connection ends. Its limit of streams bounds the tasks.
async fn requests(
    number: u64,
    http: &ConnectionHandle<ServerShared>,
    environment: &Rc<ServerEnvironment>,
) {
    let mut answers = JoinSet::new();
    // the end of the connection is what its driver gives
    while let Ok(stream) = http.accept_request().await {
        while let Some(ended) = answers.try_join_next() {
            tell(number, ended);
        }
        let (http, environment) = (http.clone(), Rc::clone(environment));
        answers.spawn_local(async move {
            if let Err(error) = answer(number, &http, stream, &environment).await {
                eprintln!(
                    "server: {} a request of connection {number} failed: {}",
                    error.layer().for_error(&error),
                    crate::report(&error)
                );
            }
        });
    }
    while let Some(ended) = answers.join_next().await {
        tell(number, ended);
    }
}

fn tell(number: u64, ended: Result<(), JoinError>) {
    if let Err(error) = ended {
        eprintln!("server: layer=app the task of a request of connection {number} failed: {error}");
    }
}

async fn answer(
    number: u64,
    http: &ConnectionHandle<ServerShared>,
    stream: ServerStream,
    environment: &ServerEnvironment,
) -> Result<(), RequestError> {
    let shared = &environment.shared;
    let request = match request::read(stream).await? {
        Request::Session(request) => request,
        Request::Other(stream, status) => {
            eprintln!(
                "server: layer=wt a request of connection {number} is for no session, and gets {}",
                status.get()
            );
            return Ok(request::refuse(stream, status).await?);
        }
    };
    let endpoint = request.endpoint.clone();
    let www = endpoint.below(&shared.www);
    if !www.is_dir() {
        eprintln!("server: layer=app connection {number} asks for {endpoint}, which is not there");
        return Ok(request.not_found().await?);
    }
    // the first of the client's that this side has
    let protocol = request
        .protocols
        .iter()
        .find(|protocol| shared.protocols.contains(protocol))
        .cloned();
    let session = request.declare(http).await?;
    if let Some(protocol) = &protocol {
        session::save_protocol(&shared.downloads, protocol).context(SaveProtocolSnafu)?;
    }
    let described = session::describe(protocol.as_ref());
    let session = request::accept(session, protocol).await?;
    eprintln!("server: connection {number} has a session with {endpoint}, with {described}");
    let job = match shared.common.test_case {
        TestCase::Fetch(carrier) => match files(&environment.requests, &endpoint) {
            Some(files) => Job::Fetch {
                carrier,
                files,
                downloads: endpoint.below(&shared.downloads).into(),
            },
            None => Job::Serve(www.into()),
        },
        TestCase::Handshake | TestCase::Serve => Job::Serve(www.into()),
    };
    session::run(session, job).await.context(SessionSnafu)?;
    eprintln!("server: the session with {endpoint} is done");
    Ok(())
}

/// What to ask for on a session with `endpoint`, if there is anything.
fn files(
    requests: &[Requests],
    endpoint: &super::names::FileName,
) -> Option<Vec<super::names::FileName>> {
    requests
        .iter()
        .find(|requests| requests.endpoint == *endpoint)
        .map(|requests| requests.files.clone())
        .filter(|files| !files.is_empty())
}
