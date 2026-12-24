//! What the programs read from their environment.
//!
//! The interop runner sets `TESTCASE`, `REQUESTS` (a client's URLs, separated
//! by white space), `SSLKEYLOGFILE` and `QLOGDIR`. An empty variable counts as
//! one that is not set.
//!
//! These change what the runner fixes, for runs without it:
//!
//! | variable | side | default |
//! | --- | --- | --- |
//! | `HATATE_INTEROP_WWW` | server | `/www` |
//! | `HATATE_INTEROP_CERTS` (`cert.pem`, `priv.key`) | server | `/certs` |
//! | `HATATE_INTEROP_ADDRESS` | server | `::`, every address of the host |
//! | `HATATE_INTEROP_PORT` | server | 443; for 0 the system chooses |
//! | `HATATE_INTEROP_DOWNLOADS` | client | `/downloads` |
//! | `HATATE_INTEROP_METHOD` | client | `GET`; also `HEAD` and `POST` |
//! | `HATATE_INTEROP_BODY_BYTES` | client | 0, the length of the content of a `POST` |

use core::{
    net::{AddrParseError, IpAddr, Ipv6Addr, SocketAddr},
    num::ParseIntError,
    str::FromStr,
};
use std::{env, path::PathBuf};

use snafu::{ResultExt as _, Snafu, ensure};

use crate::url::{Url, UrlError};

/// The exit code that tells the runner a test case is not supported.
pub const UNSUPPORTED: u8 = 127;

/// A test case, which both programs support.
///
/// Whether a connection resumed a session, and whether its requests went in
/// 0-RTT, the client tells on standard error alone: its exit code is that of
/// the requests, which can also succeed without either.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestCase {
    /// `http3`, `handshake`, `transfer` and `multiplexing`: every request on
    /// one connection, at once.
    OneConnection,
    /// `chacha20`: the same, with TLS_CHACHA20_POLY1305_SHA256 alone.
    ChaCha20,
    /// `retry`: the same, and the server answers every Initial without a token
    /// with a Retry.
    Retry,
    /// `resumption`: the first request on one connection, and the others on a
    /// second one, which resumes with a ticket of the first.
    Resumption,
    /// `zerortt`: the same, with the requests of the second connection in
    /// 0-RTT.
    ZeroRtt,
}

impl TestCase {
    /// The test case that the runner names `name`, if it is supported.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "http3" | "handshake" | "transfer" | "multiplexing" => Some(Self::OneConnection),
            "chacha20" => Some(Self::ChaCha20),
            "retry" => Some(Self::Retry),
            "resumption" => Some(Self::Resumption),
            "zerortt" => Some(Self::ZeroRtt),
            _ => None,
        }
    }
}

/// The method of a client's requests, with the content it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestMethod {
    /// `GET`.
    Get,
    /// `HEAD`.
    Head,
    /// `POST`. The answer has to be the content again.
    Post {
        /// The length of the content.
        length: u64,
    },
}

/// What every program reads, whose test cases are `T`.
#[derive(Debug)]
pub struct Common<T = TestCase> {
    /// `TESTCASE`.
    pub test_case: T,
    /// `SSLKEYLOGFILE`, where to write the key log.
    pub key_log: Option<PathBuf>,
    /// `QLOGDIR`, where each connection writes its qlog.
    pub qlog_dir: Option<PathBuf>,
}

/// What the server reads.
#[derive(Debug)]
pub struct ServerEnvironment {
    /// What the client reads too.
    pub common: Common,
    /// The directory of the files to serve.
    pub www: PathBuf,
    /// The directory of the certificate and its key.
    pub certs: PathBuf,
    /// Where to listen.
    pub address: SocketAddr,
}

/// What the client reads.
#[derive(Debug)]
pub struct ClientEnvironment {
    /// What the server reads too.
    pub common: Common,
    /// The URLs to fetch.
    pub requests: Vec<Url>,
    /// The directory for the answers.
    pub downloads: PathBuf,
    /// The method of every request.
    pub method: RequestMethod,
}

/// The environment cannot be used.
#[derive(Debug, Snafu)]
pub enum EnvironmentError {
    /// The test case is not one of [`TestCase`].
    #[snafu(display("test case {name:?} is not supported"))]
    UnsupportedTestCase {
        /// The name of the test case.
        name: String,
    },
    /// A variable is not Unicode.
    #[snafu(display("{name} is not Unicode"))]
    NotUnicode {
        /// The name of the variable.
        name: &'static str,
        /// What it is.
        source: env::VarError,
    },
    /// `REQUESTS` has a URL that the client does not fetch.
    #[snafu(display("REQUESTS has {url:?}"))]
    InvalidUrl {
        /// The URL.
        url: String,
        /// What is wrong with it.
        source: UrlError,
    },
    /// `REQUESTS` has no URL.
    #[snafu(display("REQUESTS is empty"))]
    NoRequests,
    /// `HATATE_INTEROP_ADDRESS` is not an IP address.
    #[snafu(display("HATATE_INTEROP_ADDRESS is not an IP address"))]
    InvalidAddress {
        /// Why.
        source: AddrParseError,
    },
    /// `HATATE_INTEROP_PORT` is not a port.
    #[snafu(display("HATATE_INTEROP_PORT is not a port"))]
    InvalidPort {
        /// Why.
        source: ParseIntError,
    },
    /// `HATATE_INTEROP_METHOD` is not a method the client has.
    #[snafu(display("HATATE_INTEROP_METHOD is {name:?}, not GET, HEAD or POST"))]
    UnsupportedMethod {
        /// The name of the method.
        name: String,
    },
    /// `HATATE_INTEROP_BODY_BYTES` is not a number of bytes.
    #[snafu(display("HATATE_INTEROP_BODY_BYTES is not a number of bytes"))]
    InvalidBodyBytes {
        /// Why.
        source: ParseIntError,
    },
}

impl EnvironmentError {
    /// The exit code of the program: the runner has one of its own for a test
    /// case that is not supported.
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::UnsupportedTestCase { .. } => UNSUPPORTED,
            _ => 1,
        }
    }
}

/// The variable `name`, if it is set and not empty.
pub(crate) fn text(name: &'static str) -> Result<Option<String>, EnvironmentError> {
    match env::var(name) {
        Ok(value) => Ok(Some(value).filter(|value| !value.is_empty())),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(source) => Err(source).context(NotUnicodeSnafu { name }),
    }
}

/// The value of the variable `name`, or `default`.
fn parsed<T: FromStr>(
    name: &'static str,
    default: T,
) -> Result<Result<T, T::Err>, EnvironmentError> {
    Ok(text(name)?.map_or(Ok(default), |value| value.parse()))
}

/// The path that the variable `name` gives.
fn path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

pub(crate) fn path_or(name: &str, default: &str) -> PathBuf {
    path(name).unwrap_or_else(|| default.into())
}

/// The URLs of `REQUESTS`, of which there is at least one.
pub(crate) fn urls() -> Result<Vec<Url>, EnvironmentError> {
    let urls = text("REQUESTS")?
        .unwrap_or_default()
        .split_whitespace()
        .map(|url| Url::parse(url).context(InvalidUrlSnafu { url }))
        .collect::<Result<Vec<_>, _>>()?;
    ensure!(!urls.is_empty(), NoRequestsSnafu);
    Ok(urls)
}

/// The address a server listens on.
pub(crate) fn listen_address() -> Result<SocketAddr, EnvironmentError> {
    Ok(SocketAddr::new(
        parsed("HATATE_INTEROP_ADDRESS", IpAddr::V6(Ipv6Addr::UNSPECIFIED))?
            .context(InvalidAddressSnafu)?,
        parsed("HATATE_INTEROP_PORT", 443)?.context(InvalidPortSnafu)?,
    ))
}

impl<T> Common<T> {
    /// Reads it, with the test case that `from_name` gives for a name.
    pub(crate) fn read(
        from_name: impl FnOnce(&str) -> Option<T>,
    ) -> Result<Self, EnvironmentError> {
        let name = text("TESTCASE")?.unwrap_or_default();
        let Some(test_case) = from_name(&name) else {
            return UnsupportedTestCaseSnafu { name }.fail();
        };
        Ok(Self {
            test_case,
            key_log: path("SSLKEYLOGFILE"),
            qlog_dir: path("QLOGDIR"),
        })
    }
}

impl ServerEnvironment {
    /// Reads the environment of the process.
    ///
    /// # Errors
    ///
    /// [`EnvironmentError`].
    pub fn read() -> Result<Self, EnvironmentError> {
        Ok(Self {
            common: Common::read(TestCase::from_name)?,
            www: path_or("HATATE_INTEROP_WWW", "/www"),
            certs: path_or("HATATE_INTEROP_CERTS", "/certs"),
            address: listen_address()?,
        })
    }
}

impl ClientEnvironment {
    /// Reads the environment of the process.
    ///
    /// # Errors
    ///
    /// [`EnvironmentError`].
    pub fn read() -> Result<Self, EnvironmentError> {
        let common = Common::read(TestCase::from_name)?;
        let requests = urls()?;
        let method = match text("HATATE_INTEROP_METHOD")?.as_deref() {
            None | Some("GET") => RequestMethod::Get,
            Some("HEAD") => RequestMethod::Head,
            Some("POST") => RequestMethod::Post {
                length: parsed("HATATE_INTEROP_BODY_BYTES", 0)?.context(InvalidBodyBytesSnafu)?,
            },
            Some(name) => return UnsupportedMethodSnafu { name }.fail(),
        };
        Ok(Self {
            common,
            requests,
            downloads: path_or("HATATE_INTEROP_DOWNLOADS", "/downloads"),
            method,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_test_cases_have_the_names_of_the_runner() {
        assert_eq!(TestCase::from_name("http3"), Some(TestCase::OneConnection));
        assert_eq!(TestCase::from_name("zerortt"), Some(TestCase::ZeroRtt));
        assert_eq!(TestCase::from_name("versionnegotiation"), None);
        assert_eq!(TestCase::from_name(""), None);
    }
}
