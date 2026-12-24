//! The URLs a client fetches.

use std::{borrow::Cow, path::PathBuf};

use bytes::Bytes;
use iku_uri::{Authority, AuthorityError, PathAndQuery, PathAndQueryError};
use kasen_handshake::client::{InvalidHostNameError, ServerTarget};
use snafu::{OptionExt as _, ResultExt as _, Snafu};

use crate::paths;

/// `https://<host name>[:<port>]/<path>`.
#[derive(Clone, Debug)]
pub struct Url {
    /// The host and the port, as the request names them.
    pub(crate) authority: Authority,
    /// What is asked of the server.
    pub(crate) path: PathAndQuery,
    /// The host, which the handshake names.
    pub(crate) server: ServerTarget,
    /// The name the answer is saved under.
    pub(crate) file: PathBuf,
}

/// Why a URL is not one the client fetches.
#[derive(Debug, Snafu)]
pub enum UrlError {
    /// The scheme is not `https`.
    #[snafu(display("the scheme is not https"))]
    NotHttps,
    /// There is no path.
    #[snafu(display("there is no path"))]
    NoPath,
    /// What stands for the host and the port is not valid.
    #[snafu(display("the authority is not valid"))]
    InvalidAuthority {
        /// Why.
        source: AuthorityError,
    },
    /// The host is not a DNS name, which the handshake needs.
    #[snafu(display("the host is not a DNS name"))]
    NotHostName {
        /// Why.
        source: InvalidHostNameError,
    },
    /// The path is not valid.
    #[snafu(display("the path is not valid"))]
    InvalidPath {
        /// Why.
        source: PathAndQueryError,
    },
    /// The path names no file below the directory of the downloads.
    #[snafu(display("the path names no file below a directory"))]
    NoFile,
}

impl Url {
    /// Reads `url`.
    ///
    /// # Errors
    ///
    /// [`UrlError`].
    pub fn parse(url: &str) -> Result<Self, UrlError> {
        let rest = url.strip_prefix("https://").context(NotHttpsSnafu)?;
        let (authority, path) = rest.split_at(rest.find('/').context(NoPathSnafu)?);
        let authority = Authority::new(authority.as_bytes()).context(InvalidAuthoritySnafu)?;
        let server = ServerTarget::from_host_name(&String::from_utf8_lossy(authority.host_bytes()))
            .context(NotHostNameSnafu)?;
        let path =
            PathAndQuery::new(Bytes::copy_from_slice(path.as_bytes())).context(InvalidPathSnafu)?;
        let file = paths::relative(path.path()).context(NoFileSnafu)?;
        Ok(Self {
            authority,
            path,
            server,
            file,
        })
    }

    /// The path and the query, for standard error.
    pub(crate) fn path_text(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(self.path.as_bytes())
    }

    /// The port, 443 when the URL gives none.
    pub(crate) fn port(&self) -> u16 {
        self.authority.port().unwrap_or(443)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn a_url_has_a_host_a_port_and_a_path() {
        let url = Url::parse("https://server4:4433/a/b.bin?c").unwrap();
        assert_eq!(url.server.host_name(), "server4");
        assert_eq!(url.port(), 4433);
        assert_eq!(url.path.as_bytes(), b"/a/b.bin?c");
        assert_eq!(url.file, Path::new("a/b.bin"));
        assert_eq!(Url::parse("https://server/x").unwrap().port(), 443);
    }

    #[test]
    fn a_url_that_cannot_be_fetched_is_refused() {
        assert!(matches!(
            Url::parse("http://server/x"),
            Err(UrlError::NotHttps)
        ));
        assert!(matches!(
            Url::parse("https://server"),
            Err(UrlError::NoPath)
        ));
        assert!(matches!(
            Url::parse("https://server:port/x"),
            Err(UrlError::InvalidAuthority { .. })
        ));
        assert!(matches!(
            Url::parse("https://[::1]/x"),
            Err(UrlError::NotHostName { .. })
        ));
        assert!(matches!(
            Url::parse("https://server/<"),
            Err(UrlError::InvalidPath { .. })
        ));
        assert!(matches!(
            Url::parse("https://server/../x"),
            Err(UrlError::NoFile)
        ));
    }
}
