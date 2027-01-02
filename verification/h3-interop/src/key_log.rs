//! A [`KeyLog`] that writes the NSS SSLKEYLOGFILE format to a file.

use core::fmt::Write as _;
use std::{
    fs::{File, OpenOptions},
    io::{self, Write as _},
    path::Path,
    sync::{Mutex, PoisonError},
};

use kasen_handshake::{
    key_log::{KeyLog, KeyLogLabel},
    message::HelloRandom,
};

/// A key log that appends a line for each secret to a file: the label, the
/// client_random and the secret, the last two in lowercase hexadecimal
/// (RFC 9850).
///
/// The file is shared by every connection that holds the log; each line is
/// written whole under a lock and flushed at once, so that a tool reading
/// the file meanwhile sees whole lines. A line that cannot be written is
/// reported once on standard error and the handshake goes on, as a key log
/// is only for debugging.
#[derive(Debug)]
pub(crate) struct KeyLogFile {
    file: Mutex<Option<File>>,
}

impl KeyLogFile {
    /// The key log appending to the file at `path`, created if it does not
    /// exist.
    ///
    /// # Errors
    ///
    /// When the file cannot be opened for appending.
    pub(crate) fn append_to(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Self {
            file: Mutex::new(Some(file)),
        })
    }

    /// The line for `secret` under `label` of the connection with
    /// `client_random`, with its line feed.
    fn line(label: KeyLogLabel, client_random: &HelloRandom, secret: &[u8]) -> String {
        let mut line = String::with_capacity(label.as_str().len() + 2 * (32 + secret.len()) + 3);
        line.push_str(label.as_str());
        line.push(' ');
        hex(&mut line, &client_random.0);
        line.push(' ');
        hex(&mut line, secret);
        line.push('\n');
        line
    }
}

fn hex(out: &mut String, bytes: &[u8]) {
    for byte in bytes {
        // invariant: writing to a String does not fail
        write!(out, "{byte:02x}").expect("a string takes the digits");
    }
}

impl KeyLog for KeyLogFile {
    fn log(&self, label: KeyLogLabel, client_random: &HelloRandom, secret: &[u8]) {
        let line = Self::line(label, client_random, secret);
        let mut file = self.file.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(open) = file.as_mut()
            && let Err(error) = open.write_all(line.as_bytes()).and_then(|()| open.flush())
        {
            eprintln!("layer=tls the key log stops: {error}");
            *file = None;
        }
    }
}
