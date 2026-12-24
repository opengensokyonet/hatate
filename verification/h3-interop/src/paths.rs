//! Paths of URLs as names of files below a directory.

use std::path::{Component, Path, PathBuf};

/// The name of the file that `path`, the path of a URL, means below a
/// directory, or `None` when it names nothing below it. Percent-encoded
/// characters stay as they are, so no encoding leaves the directory either.
pub(crate) fn relative(path: &[u8]) -> Option<PathBuf> {
    let path = core::str::from_utf8(path).ok()?;
    let mut name = PathBuf::new();
    for component in Path::new(path.strip_prefix('/')?).components() {
        match component {
            Component::Normal(part) => name.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    (!name.as_os_str().is_empty()).then_some(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_names_a_file_below_the_directory() {
        assert_eq!(relative(b"/a.bin").unwrap(), Path::new("a.bin"));
        assert_eq!(relative(b"/a/./b.bin").unwrap(), Path::new("a/b.bin"));
        assert_eq!(relative(b"/%2e%2e/b").unwrap(), Path::new("%2e%2e/b"));
    }

    #[test]
    fn a_path_that_leaves_the_directory_names_nothing() {
        for path in [
            "/",
            "",
            "a",
            "/.",
            "/..",
            "/../a",
            "/a/../../b",
            "/a/..",
            "//etc/passwd",
        ] {
            assert_eq!(relative(path.as_bytes()), None, "{path}");
        }
    }
}
