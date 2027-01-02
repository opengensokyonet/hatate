//! The server: it answers the requests of every connection until it is stopped.
//!
//! `GET` and `HEAD` give the files below the directory it serves, and these
//! resources of its own, which come first:
//!
//! - `/headers`: the fields of the request, a line for each
//! - `/bytes/<n>`: `n` octets, the octet at offset `i` being `i` modulo 251
//! - `/trailers`: a short text, and trailers after it
//!
//! `POST /echo` gives the content of the request back while it arrives.

use std::{path::Path, process::ExitCode, rc::Rc};

use futures_util::future::join;
use hatate_quic_sakuya::LayerAdapter;
use hatate_wire::Role;
use tokio::task::JoinSet;

use crate::{
    composition::{Announce, ServerComposition},
    environment::{ServerEnvironment, TestCase},
    http3,
    listen::{Listen, ServeError, serve},
};

mod request;

/// What HTTP/3 of the server runs on.
type Layer = http3::Layer<ServerComposition>;

/// Runs the server in the environment the runner gives.
pub fn main() -> ExitCode {
    Announce::Http3.log("server");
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

async fn run(environment: ServerEnvironment) -> Result<!, ServeError> {
    let ServerEnvironment {
        common,
        www,
        certs,
        address,
    } = environment;
    let listen = Listen {
        address,
        certs,
        key_log: common.key_log,
        qlog_dir: common.qlog_dir,
        announce: Announce::Http3,
        chacha20_only: common.test_case == TestCase::ChaCha20,
        early_data: common.test_case == TestCase::ZeroRtt,
        always_retry: common.test_case == TestCase::Retry,
    };
    let www: Rc<Path> = www.into();
    serve(listen, move |number, layer| {
        let www = Rc::clone(&www);
        async move {
            let (http, driver) = http3::start(LayerAdapter::new(layer), Role::Server);
            let (end, ()) = join(driver, requests(number, http, &www)).await;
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
async fn requests(number: u64, http: http3::Connection<Layer>, www: &Rc<Path>) {
    let mut answers = JoinSet::new();
    // the end of the connection is what its driver gives
    while let Ok(stream) = http.accept_request().await {
        while let Some(ended) = answers.try_join_next() {
            answered(number, ended);
        }
        let www = Rc::clone(www);
        answers.spawn_local(async move {
            let id = stream.send.id().get();
            if let Err(error) = request::answer(stream, &www).await {
                eprintln!(
                    "server: {} the request on stream {id} of connection {number} failed: {}",
                    error.layer().for_error(&error),
                    crate::report(&error)
                );
            }
        });
    }
    while let Some(ended) = answers.join_next().await {
        answered(number, ended);
    }
}

fn answered(number: u64, ended: Result<(), tokio::task::JoinError>) {
    if let Err(error) = ended {
        eprintln!("server: layer=app the task of a request of connection {number} failed: {error}");
    }
}
