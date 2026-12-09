//! PUSH_PROMISE frames ([RFC 9114 §7.2.5]): a Push ID and an encoded field
//! section, on a request stream.
//!
//! [RFC 9114 §7.2.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.5
use super::{
    Frame, PushId, PushPromiseFrameType,
    payload::{PayloadError, PayloadSource},
};
use crate::error_code::{ErrorCode, ErrorCodeOf};
use nitori_call::ReceiverAccess;
use nitori_codec::{
    DecodeFrom, DecodeOn, EncodeInto, EncodeOn, EncodedLen, KnownLen, Whole, Widen,
    staged::{KeepsIo, MapIo},
};
use nitori_io::{Combine, Read, Value, Write};
use sakuya_var_int::{
    VarIntField,
    stream::{ReadVarIntError, WriteVarIntError},
};
use snafu::{ResultExt, Snafu};

/// A PUSH_PROMISE frame: the frame type PUSH_PROMISE with a
/// [`PushPromisePayload`].
pub type PushPromiseFrame<P, M = ()> = Frame<PushPromiseFrameType, PushPromisePayload<P, M>, M>;

/// The payload of a PUSH_PROMISE frame ([RFC 9114 §7.2.5]): the Push ID,
/// with the metadata `M` of its bytes, and the encoded field section `P`,
/// which takes the rest of the payload.
///
/// Decoded from a [`FramePayload`](super::payload::FramePayload), it reads
/// the Push ID as a [`Whole`] value and keeps the rest of the payload as the
/// section. Written, it is a value that encodes the section, such as a
/// [`Chunks`](nitori_codec::payload::Chunks) of a source of its bytes.
///
/// [RFC 9114 §7.2.5]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.5
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, MapIo)]
#[map_io(P)]
pub struct PushPromisePayload<P, M = ()> {
    /// The Push ID.
    pub push_id: Value<VarIntField<PushId>, M>,
    /// The encoded field section.
    pub section: P,
}

/// Reads the Push ID and gives the rest of the frame payload as the section.
impl<S, F, M> DecodeOn<S> for PushPromisePayload<S, M>
where
    S: ReceiverAccess<Family = PayloadSource<F>>,
    F: Read<Metadata = M>,
    M: Combine + Unpin,
{
    type Error = DecodePushPromisePayloadError<ReadVarIntError<PayloadError<F::Error>>>;
    type Decoded = KeepsIo<Self>;

    async fn decode_on(source: &mut S) -> Result<Self::Decoded, Self::Error> {
        // A Push ID read midway leaves the rest of the payload out of line.
        let Whole(push_id) = Whole::<Value<VarIntField<PushId>, M>>::decode_from(source)
            .await
            .context(DecodePushPromisePayloadSnafu)?;
        Ok(KeepsIo::new(|section| PushPromisePayload {
            push_id,
            section,
        }))
    }
}

/// A [`PushPromisePayload`] could not be decoded, failing with `E`: the
/// payload ended before its Push ID, or the stream failed.
#[derive(Debug, Snafu)]
#[snafu(display("could not decode the PUSH_PROMISE payload"))]
pub struct DecodePushPromisePayloadError<E> {
    source: E,
}

impl<E> DecodePushPromisePayloadError<E> {
    /// The failure of reading the integer.
    pub const fn read_error(&self) -> &E {
        &self.source
    }
}

/// The code of the failure of reading the integer: H3_FRAME_ERROR when the
/// payload is shorter than the Push ID ([RFC 9114 §7.1]).
///
/// [RFC 9114 §7.1]: https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1
impl<E: ErrorCodeOf<ErrorCode>> ErrorCodeOf<ErrorCode> for DecodePushPromisePayloadError<E> {
    fn error_code(&self) -> Option<ErrorCode> {
        self.source.error_code()
    }
}

/// The length of the Push ID and of the section.
impl<P: EncodedLen<Length: Widen<u64>>, M> EncodedLen for PushPromisePayload<P, M> {
    type Length = u64;
    type LengthError = P::LengthError;

    async fn encoded_len(&mut self) -> Result<u64, P::LengthError> {
        let push_id: u64 = Widen::<u64>::widen(self.push_id.known_len());
        // A sum past u64::MAX is past 2^62 - 1 too, which building the frame
        // reports.
        Ok(push_id.saturating_add(self.section.encoded_len().await?.widen()))
    }
}

impl<P: KnownLen<Length: Widen<u64>>, M> KnownLen for PushPromisePayload<P, M> {
    fn known_len(&self) -> u64 {
        Widen::<u64>::widen(self.push_id.known_len())
            .saturating_add(self.section.known_len().widen())
    }
}

/// Writes the Push ID and then the section.
impl<S, P, M, O, E> EncodeOn<S> for PushPromisePayload<P, M>
where
    S: ReceiverAccess<Family: Write<M, Report: Combine>>,
    P: for<'a> EncodeInto<&'a mut S, Output = O, Error = E>,
{
    type Output = PushPromiseOutput<<S::Family as Write<M>>::Report, O>;
    type Error = EncodePushPromiseError<<S::Family as Write<M>>::Error, E>;

    async fn encode_on(self, sink: &mut S) -> Result<Self::Output, Self::Error> {
        let push_id = self
            .push_id
            .encode_into(&mut *sink)
            .await
            .context(encode_push_promise_error::PushIdSnafu)?;
        let section = self
            .section
            .encode_into(sink)
            .await
            .context(encode_push_promise_error::SectionSnafu)?;
        Ok(PushPromiseOutput { push_id, section })
    }
}

/// What writing a [`PushPromisePayload`] produced: the report `R` of writing
/// the Push ID and the output `O` of the section.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PushPromiseOutput<R, O> {
    /// The report of writing the Push ID.
    pub push_id: R,
    /// What encoding the section produced.
    pub section: O,
}

/// Failures of writing a [`PushPromisePayload`] into a sink whose failures
/// are `W`, with a section whose failures are `P`.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum EncodePushPromiseError<W, P> {
    /// The Push ID could not be written.
    #[snafu(display("could not write push ID"))]
    PushId {
        /// The failure of writing the integer.
        source: WriteVarIntError<W>,
    },
    /// The field section could not be written.
    #[snafu(display("could not write PUSH_PROMISE field section"))]
    Section {
        /// The section's failure.
        source: P,
    },
}
