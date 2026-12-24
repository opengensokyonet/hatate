//! What the WebTransport programs read from their environment.
//!
//! The interop runner sets `TESTCASE`, `REQUESTS`, `PROTOCOLS` (application
//! protocols separated by white space, the most preferred first),
//! `SSLKEYLOGFILE` and `QLOGDIR`. The `REQUESTS` of a client are URLs, with the
//! endpoint of the session as the first component of the path and the file to ask
//! for as the rest, if it is to ask for any. Those of a server are such paths
//! alone.
//!
//! The variables that [`crate::environment`] has for runs without the runner
//! apply here too, except those of requests: `HATATE_INTEROP_WWW` and
//! `HATATE_INTEROP_DOWNLOADS` to both programs, and `HATATE_INTEROP_CERTS`,
//! `HATATE_INTEROP_ADDRESS` and `HATATE_INTEROP_PORT` to the server.

use core::net::SocketAddr;
use std::path::PathBuf;

use bytes::Bytes;
use hatate_wire::Role;
use iku_structured_fields::InvalidStringCharacterError;
use snafu::{ResultExt as _, Snafu, ensure};

use super::names::{FileName, FileNameError};
use crate::{
    environment::{Common, EnvironmentError, UNSUPPORTED, listen_address, path_or, text, urls},
    url::Url,
};

/// What files are asked for and sent over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    /// Unidirectional streams, one for the request and one for the file.
    Unidirectional,
    /// Bidirectional streams, with the request one way and the file the other.
    Bidirectional,
    /// Datagrams, one for the request and one for the file.
    Datagram,
}

/// A test case, as one of the programs sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestCase {
    /// `handshake`: a session, and nothing on it.
    Handshake,
    /// `transfer`: the peer asks for files.
    Serve,
    /// `transfer-unidirectional-receive` and the like for a client, and
    /// `transfer-unidirectional-send` and the like for a server: this side asks
    /// for files.
    Fetch(Carrier),
}

impl TestCase {
    /// The test case that the runner names `name` to the program of `role`, if
    /// it is supported.
    pub fn from_name(role: Role, name: &str) -> Option<Self> {
        match name {
            "handshake" => return Some(Self::Handshake),
            "transfer" => return Some(Self::Serve),
            _ => {}
        }
        // the direction is that of the client's
        let direction = match role {
            Role::Client => "-receive",
            Role::Server => "-send",
        };
        Some(Self::Fetch(
            match name.strip_prefix("transfer-")?.strip_suffix(direction)? {
                "unidirectional" => Carrier::Unidirectional,
                "bidirectional" => Carrier::Bidirectional,
                "datagram" => Carrier::Datagram,
                _ => return None,
            },
        ))
    }
}

/// An endpoint of sessions, and the files to ask for on a session with it.
#[derive(Clone, Debug)]
pub(super) struct Requests {
    /// The endpoint, which is also the name of the directory of its files.
    pub(super) endpoint: FileName,
    pub(super) files: Vec<FileName>,
}

/// What both programs read.
#[derive(Debug)]
pub(super) struct SharedEnvironment {
    pub(super) common: Common<TestCase>,
    /// The application protocols, the most preferred first.
    pub(super) protocols: Vec<iku_structured_fields::String>,
    /// The directory of the files to serve.
    pub(super) www: PathBuf,
    /// The directory for the files asked for.
    pub(super) downloads: PathBuf,
}

/// What the server reads.
#[derive(Debug)]
pub(super) struct ServerEnvironment {
    pub(super) shared: SharedEnvironment,
    /// What to ask for, on the session of each endpoint.
    pub(super) requests: Vec<Requests>,
    /// The directory of the certificate and its key.
    pub(super) certs: PathBuf,
    /// Where to listen.
    pub(super) address: SocketAddr,
}

/// What the client reads.
#[derive(Debug)]
pub(super) struct ClientEnvironment {
    pub(super) shared: SharedEnvironment,
    /// The first URL, for the server.
    pub(super) url: Url,
    /// The endpoint of the session, and what to ask for on it.
    pub(super) requests: Requests,
}

/// The environment cannot be used.
#[derive(Debug, Snafu)]
pub(super) enum WebTransportEnvironmentError {
    /// What all programs read cannot be used.
    #[snafu(transparent)]
    Common { source: EnvironmentError },
    /// `PROTOCOLS` has a name that a structured field cannot carry.
    #[snafu(display("PROTOCOLS has {protocol:?}"))]
    InvalidProtocol {
        protocol: String,
        source: InvalidStringCharacterError,
    },
    /// `REQUESTS` has a path that is not one of a file.
    #[snafu(display("REQUESTS has {path:?}"))]
    InvalidPath { path: String, source: FileNameError },
    /// The test case asks for files, and `REQUESTS` has none.
    #[snafu(display("REQUESTS has no file to ask for"))]
    NoFiles,
    /// The URLs have more than one endpoint, and hatate has one session at a
    /// time on a connection.
    #[snafu(display(
        "REQUESTS has the endpoints {first} and {second}, and one session at a time is supported"
    ))]
    SeveralEndpoints { first: String, second: String },
    /// The URLs have more than one server, and the client makes one connection.
    #[snafu(display("REQUESTS has more than one server, and one connection is supported"))]
    SeveralServers,
}

impl WebTransportEnvironmentError {
    /// The exit code of the program: the runner has one of its own for what is
    /// not supported.
    pub(super) const fn exit_code(&self) -> u8 {
        match self {
            Self::Common { source } => source.exit_code(),
            Self::SeveralEndpoints { .. } | Self::SeveralServers => UNSUPPORTED,
            _ => 1,
        }
    }
}

impl SharedEnvironment {
    fn read(role: Role) -> Result<Self, WebTransportEnvironmentError> {
        let common = Common::read(|name| TestCase::from_name(role, name))?;
        let protocols = text("PROTOCOLS")?
            .unwrap_or_default()
            .split_whitespace()
            .map(|protocol| {
                iku_structured_fields::String::new(Bytes::copy_from_slice(protocol.as_bytes()))
                    .context(InvalidProtocolSnafu { protocol })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            common,
            protocols,
            www: path_or("HATATE_INTEROP_WWW", "/www"),
            downloads: path_or("HATATE_INTEROP_DOWNLOADS", "/downloads"),
        })
    }

    /// Whether this side asks for files.
    fn fetches(&self) -> bool {
        matches!(self.common.test_case, TestCase::Fetch(_))
    }
}

/// The endpoints of `paths`, each with its files, in their order. A path is
/// `<endpoint>/<file>`, or an endpoint alone.
fn by_endpoint<'a>(
    paths: impl Iterator<Item = &'a str>,
) -> Result<Vec<Requests>, WebTransportEnvironmentError> {
    let mut all: Vec<Requests> = Vec::new();
    for path in paths {
        let (endpoint, file) = path.split_once('/').unwrap_or((path, ""));
        let name = |name| FileName::new(name).context(InvalidPathSnafu { path });
        let endpoint = name(endpoint)?;
        let file = (!file.is_empty()).then(|| name(file)).transpose()?;
        match all
            .iter_mut()
            .find(|requests| requests.endpoint == endpoint)
        {
            Some(requests) => requests.files.extend(file),
            None => all.push(Requests {
                endpoint,
                files: file.into_iter().collect(),
            }),
        }
    }
    Ok(all)
}

impl ServerEnvironment {
    /// Reads the environment of the process.
    pub(super) fn read() -> Result<Self, WebTransportEnvironmentError> {
        let shared = SharedEnvironment::read(Role::Server)?;
        let requests = by_endpoint(text("REQUESTS")?.unwrap_or_default().split_whitespace())?;
        ensure!(
            !shared.fetches() || requests.iter().any(|requests| !requests.files.is_empty()),
            NoFilesSnafu
        );
        Ok(Self {
            shared,
            requests,
            certs: path_or("HATATE_INTEROP_CERTS", "/certs"),
            address: listen_address()?,
        })
    }
}

impl ClientEnvironment {
    /// Reads the environment of the process.
    pub(super) fn read() -> Result<Self, WebTransportEnvironmentError> {
        let shared = SharedEnvironment::read(Role::Client)?;
        let mut urls = urls()?;
        let paths: Vec<_> = urls.iter().map(Url::path_text).collect();
        let mut endpoints = by_endpoint(paths.iter().map(|path| path.trim_start_matches('/')))?;
        if let [first, second, ..] = &endpoints[..] {
            return SeveralEndpointsSnafu {
                first: first.endpoint.as_str(),
                second: second.endpoint.as_str(),
            }
            .fail();
        }
        // invariant: there is a URL, and so an endpoint
        let requests = endpoints.swap_remove(0);
        let url = urls.swap_remove(0);
        let server = |url: &Url| (url.server.host_name().to_owned(), url.port());
        ensure!(
            urls.iter().all(|other| server(other) == server(&url)),
            SeveralServersSnafu
        );
        ensure!(
            !shared.fetches() || !requests.files.is_empty(),
            NoFilesSnafu
        );
        Ok(Self {
            shared,
            url,
            requests,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_side_asks_in_its_own_test_cases() {
        let case = TestCase::from_name;
        assert_eq!(
            case(Role::Client, "transfer-datagram-receive"),
            Some(TestCase::Fetch(Carrier::Datagram))
        );
        assert_eq!(
            case(Role::Server, "transfer-unidirectional-send"),
            Some(TestCase::Fetch(Carrier::Unidirectional))
        );
        assert_eq!(case(Role::Client, "transfer-unidirectional-send"), None);
        assert_eq!(case(Role::Server, "transfer-datagram-receive"), None);
        assert_eq!(case(Role::Server, "transfer"), Some(TestCase::Serve));
        assert_eq!(case(Role::Client, "http3"), None);
    }

    #[test]
    fn the_files_of_an_endpoint_come_together() {
        let all = by_endpoint(["a/1", "b/2/3", "a/4", "c", "d/"].into_iter()).unwrap();
        let all: Vec<_> = all
            .iter()
            .map(|requests| {
                let files: Vec<_> = requests.files.iter().map(FileName::as_str).collect();
                (requests.endpoint.as_str(), files)
            })
            .collect();
        assert_eq!(
            all,
            [
                ("a", vec!["1", "4"]),
                ("b", vec!["2/3"]),
                ("c", vec![]),
                ("d", vec![])
            ]
        );
        assert!(by_endpoint(["../a"].into_iter()).is_err());
    }
}
