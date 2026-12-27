//! The values a header builder can convert before taking a section.

use alloc::vec::Vec;

use bytes::Bytes;
use hatate_qpack::{field_line::FieldLine as WireFieldLine, section::SectionPrefix};
use hatate_wire::frame::{FrameHeader, HeadersFrameType};
use iku_semantics::field::FieldLine;
use nitori_io::Value;

use crate::{
    PseudoHeaders,
    origins::{LineOf, Meta},
};

/// The start of a received field section before conversion for
/// [`BuildHeaders::begin`](crate::BuildHeaders::begin).
///
/// The reader lends the header metadata (`H = &M`) for the conversion.
/// Select `ReceivedStart<R, M, O>` as the builder's start to keep it: the
/// conversion clones the two header marks and moves the rest. The default
/// builder takes only [`pseudo`](Self::pseudo).
#[derive(Debug, PartialEq, Eq)]
pub struct ReceivedStart<R, M, O, H = M> {
    /// The checked request, response or trailers.
    pub pseudo: PseudoHeaders<R>,
    /// The HEADERS frame's type and payload length as encoded.
    pub header: FrameHeader<HeadersFrameType, H>,
    /// The QPACK section prefix and the metadata of its bytes.
    pub prefix: Value<SectionPrefix, M>,
    /// The recorded pseudo-headers in wire order. Empty with the unit
    /// recorder and for trailers. A Host fallback has no pseudo-header
    /// on the wire and appears only in [`BuildHeaders::finish`](crate::BuildHeaders::finish).
    ///
    /// To keep just the names and QPACK representations, select a custom
    /// [`DecoderOrigins`](crate::DecoderOrigins) with [`RangesOnly`](crate::RangesOnly)
    /// and use `()` for both `Entry` and `Line`. This records the order without
    /// retaining a history per dynamic entry or a list of read segments.
    pub lines: Vec<PseudoHeaderSource<O>>,
}

/// The representation and origin of a pseudo-header before HTTP
/// assembled it into [`PseudoHeaders`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PseudoHeaderSource<O> {
    /// The decoded name including its leading colon, even for an indexed
    /// field whose representation carries only an index.
    pub name: Bytes,
    /// The original QPACK field line representation.
    pub wire: WireFieldLine<Bytes, Vec<u8>>,
    /// What [`DecoderOrigins::field`](crate::DecoderOrigins::field) returned.
    pub origin: O,
}

/// A received ordinary field before conversion for
/// [`BuildHeaders::push`](crate::BuildHeaders::push). Choose this as the
/// builder's line for the full record, or implement [`From`] for an
/// application type to keep only selected parts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReceivedFieldLine<O> {
    /// The HTTP field line and the indexing policy the reader assigned.
    pub line: FieldLine,
    /// The original QPACK field line representation.
    pub wire: WireFieldLine<Bytes, Vec<u8>>,
    /// The decoder's record for this line, or `()` by default.
    pub origin: O,
}

impl<R, M, O, H> From<ReceivedStart<R, M, O, H>> for PseudoHeaders<R> {
    fn from(input: ReceivedStart<R, M, O, H>) -> Self {
        input.pseudo
    }
}

impl<R, M: Clone, O> From<ReceivedStart<R, M, O, &M>> for ReceivedStart<R, M, O> {
    fn from(input: ReceivedStart<R, M, O, &M>) -> Self {
        Self {
            pseudo: input.pseudo,
            header: input.header.cloned(),
            prefix: input.prefix,
            lines: input.lines,
        }
    }
}

impl<O> From<ReceivedFieldLine<O>> for FieldLine {
    fn from(input: ReceivedFieldLine<O>) -> Self {
        input.line
    }
}

pub(crate) type StartOf<'a, R, C> = ReceivedStart<R, Meta<C>, LineOf<C>, &'a Meta<C>>;
pub(crate) type ReceivedLineOf<C> = ReceivedFieldLine<LineOf<C>>;
