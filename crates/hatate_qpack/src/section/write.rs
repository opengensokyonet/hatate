use super::SectionPrefix;
use crate::field_line::{self, FieldLine, Prepared};
use alloc::vec::Vec;
use bytes::{Buf, Bytes};
use core::fmt;
use nitori_call::ReceiverAccess;
use nitori_codec::{EncodeInto, EncodeOn, EncodedLen, KnownLen};
use nitori_io::{
    Combine, Write,
    calls::{WriteAllError, WriteAllExt as _},
};
use snafu::{ResultExt, Snafu};

/// A prepared QPACK field section payload ready to be encoded via
/// `nitori_codec`.
///
/// [`FieldSectionPayload::new`] validates and measures `prefix` and every line
/// upfront, including dynamic table references and nonzero or negative
/// prefixes, and implements [`KnownLen`], [`EncodedLen`], and [`EncodeOn`].
pub struct FieldSectionPayload<S = Bytes, H = Bytes> {
    prefix: SectionPrefix,
    lines: Vec<Prepared<S, H>>,
    wire_len: u64,
}

impl<S, H> FieldSectionPayload<S, H> {
    /// Validates and measures `prefix` and `lines`, returning a payload whose
    /// encoded wire length is known upfront.
    ///
    /// Dynamic table references (`Relative` / `PostBase`) and nonzero or
    /// negative section prefixes are permitted.
    ///
    /// # Errors
    ///
    /// [`FieldSectionPayloadError`] if preparing a line fails or the total wire
    /// length exceeds `u64::MAX`.
    pub fn new<I>(prefix: SectionPrefix, lines: I) -> Result<Self, FieldSectionPayloadError>
    where
        S: Buf,
        H: Buf,
        I: IntoIterator<Item = FieldLine<S, H>>,
    {
        let mut wire_len = prefix.known_len();
        let iter = lines.into_iter();
        let (lower, _) = iter.size_hint();
        let mut prepared = Vec::with_capacity(lower.min(1024));
        for (index, line) in iter.enumerate() {
            let field =
                Prepared::new(line).context(field_section_payload_error::LineSnafu { index })?;
            wire_len = u64::try_from(field.len)
                .ok()
                .and_then(|len| wire_len.checked_add(len))
                .ok_or(FieldSectionPayloadError::TooLong)?;
            prepared.push(field);
        }
        Ok(Self {
            prefix,
            lines: prepared,
            wire_len,
        })
    }

    /// The section prefix.
    pub const fn prefix(&self) -> SectionPrefix {
        self.prefix
    }
}

impl<S, H> fmt::Debug for FieldSectionPayload<S, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FieldSectionPayload")
            .field("prefix", &self.prefix)
            .field("line_count", &self.lines.len())
            .field("wire_len", &self.wire_len)
            .finish()
    }
}

/// Preparing a [`FieldSectionPayload`] failed.
#[derive(Debug, PartialEq, Eq, Snafu)]
#[snafu(module)]
pub enum FieldSectionPayloadError {
    /// Could not prepare the selected representation of a field line.
    #[snafu(display("could not encode field {index}"))]
    Line {
        /// Zero-based position in the input.
        index: usize,
        /// The field encoding failure.
        source: field_line::WriteError,
    },
    /// The total encoded wire length exceeds `u64::MAX`.
    #[snafu(display("encoded field section exceeds u64::MAX octets"))]
    TooLong,
}

impl<S, H> KnownLen for FieldSectionPayload<S, H> {
    fn known_len(&self) -> u64 {
        self.wire_len
    }
}

impl<S, H> EncodedLen for FieldSectionPayload<S, H> {
    type Length = u64;
    type LengthError = !;

    async fn encoded_len(&mut self) -> Result<u64, !> {
        Ok(self.wire_len)
    }
}

impl<Sink, S, H> EncodeOn<Sink> for FieldSectionPayload<S, H>
where
    Sink: ReceiverAccess<Family: Write<(), Report: Combine>>,
    S: Buf,
    H: Buf,
{
    type Output = <Sink::Family as Write<()>>::Report;
    type Error = EncodeFieldSectionError<<Sink::Family as Write<()>>::Error>;

    async fn encode_on(self, sink: &mut Sink) -> Result<Self::Output, Self::Error> {
        let mut report = self
            .prefix
            .encode_into(&mut *sink)
            .await
            .context(encode_field_section_error::PrefixSnafu)?;
        for (index, field) in self.lines.into_iter().enumerate() {
            let line_report = sink
                .write_all(field, ())
                .await
                .context(encode_field_section_error::LineSnafu { index })?;
            report = report.combine(line_report);
        }
        Ok(report)
    }
}

/// Failures of writing a [`FieldSectionPayload`] into a sink whose failures are
/// `W`; bytes accepted before the failure stay written.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum EncodeFieldSectionError<W> {
    /// The field section prefix could not be written.
    #[snafu(display("could not write field section prefix"))]
    Prefix {
        /// The failure of writing the prefix.
        source: WriteAllError<W>,
    },
    /// A field line could not be written.
    #[snafu(display("could not write field line {index}"))]
    Line {
        /// Zero-based position of the field line in the section.
        index: usize,
        /// The failure of writing the line.
        source: WriteAllError<W>,
    },
}
