//! The names of files, as the peers of a session give them to each other.

use core::fmt;
use std::path::{Path, PathBuf};

use snafu::{OptionExt as _, Snafu};

use crate::paths;

/// The name of a file below the directory of a session's endpoint. It never
/// leaves the directory, and it has no line feed, which ends it in a `PUSH`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct FileName(String);

/// A name names no file below a directory.
#[derive(Clone, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("{name:?} names no file below a directory"))]
pub struct FileNameError {
    name: String,
}

impl FileName {
    pub(super) fn new(name: &str) -> Result<Self, FileNameError> {
        paths::relative(format!("/{name}").as_bytes())
            .filter(|_| !name.contains('\n'))
            .context(FileNameSnafu { name })?;
        Ok(Self(name.to_owned()))
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }

    /// The path of the file in `directory`.
    pub(super) fn below(&self, directory: &Path) -> PathBuf {
        directory.join(&self.0)
    }
}

impl fmt::Display for FileName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_stays_below_its_directory() {
        let name = FileName::new("a/b.bin").unwrap();
        assert_eq!(name.below(Path::new("/www/x")), Path::new("/www/x/a/b.bin"));
        for name in ["", ".", "..", "../a", "a/../../b", "/etc/passwd", "a\nb"] {
            assert!(FileName::new(name).is_err(), "{name:?}");
        }
    }
}
